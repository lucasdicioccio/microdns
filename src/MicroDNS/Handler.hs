{-# LANGUAGE OverloadedStrings #-}

module MicroDNS.Handler where

import Control.Monad (forever, void)
import Data.ByteString (ByteString)
import qualified Data.ByteString as ByteString
import Data.Coerce (coerce)
import Data.List (nub, sortOn)
import Data.Maybe (isJust, listToMaybe)
import Data.Ord (Down (..))
import Data.Streaming.Network (bindPortUDP)
import Data.Text (Text)
import qualified Data.Text as Text
import qualified Data.Text.Encoding as Text
import qualified Network.DNS as DNS
import Network.Socket (SockAddr, Socket)
import Prod.Tracer
import qualified Prometheus as Prometheus

import MicroDNS.DAI
import MicroDNS.Runtime
import MicroDNS.Transport (transportLabel)

newtype Apex = Apex {getApex :: ByteString}
    deriving (Show, Eq, Ord)

endsWithDot :: ByteString -> Bool
endsWithDot bs =
    ByteString.takeEnd 1 bs == "."

apexify :: ByteString -> Apex
apexify bs
    | endsWithDot bs = Apex bs
    | otherwise = Apex (bs <> ".")

apexFromText :: Text -> Apex
apexFromText = apexify . Text.encodeUtf8

type QuestionLookup m = DNS.Question -> m [DNS.ResourceRecord]

ioLookup :: (Applicative m) => m [DNS.ResourceRecord] -> QuestionLookup m
ioLookup records q =
    lookupRecord <$> records <*> pure q

{- | Answers a question from a flat list of records.

Names compare case-insensitively, with or without a trailing dot.

When no record owns the queried name, a wildcard may answer it (RFC 4592):
find the closest encloser (the nearest ancestor of the queried name that
owns a record or has records below it), and if @*.\<closest encloser\>@ owns
records, answer from those with the queried name as owner. A name that owns
records of any type, or that has records below it, is never answered by a
wildcard.
-}
lookupRecord :: [DNS.ResourceRecord] -> DNS.Question -> [DNS.ResourceRecord]
lookupRecord records DNS.Question{DNS.qname = qname, DNS.qtype = qtype} =
    case sourceName of
        Nothing -> []
        Just src ->
            let
                exacts = filter (matchExact src) records
                cnamed = filter (matchCName src) records
                recursedOnce = filter (matchCNameRecursion cnamed) records
             in
                map (renameOwner src) (exacts <> cnamed) <> recursedOnce
  where
    qname' = normalizeName qname

    names :: [Text]
    names = map (normalizeName . DNS.rrname) records

    sourceName :: Maybe Text
    sourceName = wildcardSource names qname'

    -- synthesized answers carry the queried name as owner
    renameOwner :: Text -> DNS.ResourceRecord -> DNS.ResourceRecord
    renameOwner src rr
        | src == qname' = rr
        | otherwise = rr{DNS.rrname = qname}

    matchExact src (DNS.ResourceRecord name_ qtyp_ _ _ _) =
        qtyp_ == qtype && normalizeName name_ == src

    matchCName src (DNS.ResourceRecord name_ qtyp_ _ _ _) =
        qtyp_ == DNS.CNAME && normalizeName name_ == src

    matchCNameRecursion :: [DNS.ResourceRecord] -> DNS.ResourceRecord -> Bool
    matchCNameRecursion cnames (DNS.ResourceRecord name_ qtyp_ _ _ _) =
        qtyp_ == qtype && any (matchCNameRecord (normalizeName name_)) cnames

    matchCNameRecord recordName (DNS.ResourceRecord _ _ _ _ (DNS.RD_CNAME cnamedName)) = normalizeName cnamedName == recordName
    matchCNameRecord _ _ = False

{- | The owner name whose records answer a query for the given (normalized)
name: the name itself when it exists, else the wildcard at its closest
encloser when that wildcard owns records, else nothing.
-}
wildcardSource :: [Text] -> Text -> Maybe Text
wildcardSource names qname
    | nameExists qname = Just qname
    | otherwise = case filter nameExists (ancestors qname) of
        [] -> Nothing
        (closestEncloser : _) ->
            let wildcard = "*." <> closestEncloser
             in if wildcard `elem` names then Just wildcard else Nothing
  where
    -- a name exists when it owns records or is an empty non-terminal
    nameExists n = any (\x -> x == n || ("." <> n) `Text.isSuffixOf` x) names

    -- strict ancestors, nearest first (root excluded)
    ancestors n = case Text.breakOn "." n of
        (_, rest)
            | Text.length rest <= 1 -> []
            | otherwise -> let parent = Text.drop 1 rest in parent : ancestors parent

-- | Lowercased, with a trailing dot.
normalizeName :: ByteString -> Text
normalizeName bs =
    let t = Text.toLower $ Text.decodeUtf8 bs -- todo: better for dns
     in if Text.isSuffixOf "." t then t else t <> "."

pureLookup :: (Applicative m) => [DNS.ResourceRecord] -> QuestionLookup m
pureLookup records = ioLookup (pure records)

-- | What an authoritative server says to one question.
data Answer
    = Answer
    { answerRCode :: DNS.RCODE
    , answerRecords :: [DNS.ResourceRecord]
    , authorityRecords :: [DNS.ResourceRecord]
    }
    deriving (Show, Eq)

type AnswerLookup m = DNS.Question -> m Answer

ioAnswer :: (Functor m) => [Apex] -> m [DNS.ResourceRecord] -> AnswerLookup m
ioAnswer apexes records q =
    (\rrs -> answerQuestion apexes rrs q) <$> records

{- | Answers a question as the authoritative server for the given zone apexes.

Every apex owns an SOA and NS records: the ones in the records when there
are some, else synthesised ones (see 'withApexRecords').

For a name inside one of the zones (the closest apex wins):

* records of the asked type (or a CNAME) answer NOERROR with them;
* a name that exists with other types only (it owns records, has records
  below it, or a wildcard covers it) answers NOERROR with no records;
* any other name answers NXDOMAIN.

The two negative answers carry the zone's SOA in the authority section
(RFC 2308). A name outside every zone answers NOERROR with whatever records
match it, as before.
-}
answerQuestion :: [Apex] -> [DNS.ResourceRecord] -> DNS.Question -> Answer
answerQuestion apexes records0 q =
    case zone of
        Nothing -> Answer DNS.NoErr found []
        Just apexName
            | not (null found) -> Answer DNS.NoErr found []
            | nameExists -> Answer DNS.NoErr [] (soaOf apexName)
            | otherwise -> Answer DNS.NameErr [] (soaOf apexName)
  where
    records = withApexRecords apexes records0
    found = lookupRecord records q
    qname' = normalizeName (DNS.qname q)

    zone :: Maybe Text
    zone =
        listToMaybe $
            sortOn (Down . Text.length) $
                filter (`inZone` qname') $
                    map apexName apexes

    nameExists :: Bool
    nameExists = isJust $ wildcardSource (map (normalizeName . DNS.rrname) records) qname'

    soaOf :: Text -> [DNS.ResourceRecord]
    soaOf n = filter (ownsType DNS.SOA n) records

{- | Adds an NS and an SOA record at each apex that has none in the records.

The synthesised NS names the apex itself as its nameserver. The synthesised
SOA names the apex's first NS as primary, @hostmaster.\<apex\>@ as contact,
serial 1, and a negative-caching TTL of 300 seconds (the zone's record TTL).
-}
withApexRecords :: [Apex] -> [DNS.ResourceRecord] -> [DNS.ResourceRecord]
withApexRecords apexes records =
    records <> concatMap synthesise (nub $ map getApex apexes)
  where
    synthesise :: ByteString -> [DNS.ResourceRecord]
    synthesise apex =
        let n = normalizeName apex
            existingNS = filter (ownsType DNS.NS n) records
            newNS = [DNS.ResourceRecord apex DNS.NS DNS.classIN 300 (DNS.RD_NS apex) | null existingNS]
            primary = case [target | DNS.ResourceRecord _ _ _ _ (DNS.RD_NS target) <- existingNS <> newNS] of
                (target : _) -> target
                [] -> apex
            newSOA =
                [ DNS.ResourceRecord apex DNS.SOA DNS.classIN 300 $
                    DNS.RD_SOA primary ("hostmaster." <> apex) 1 3600 600 86400 300
                | not (any (ownsType DNS.SOA n) records)
                ]
         in newNS <> newSOA

ownsType :: DNS.TYPE -> Text -> DNS.ResourceRecord -> Bool
ownsType typ n rr = DNS.rrtype rr == typ && normalizeName (DNS.rrname rr) == n

apexName :: Apex -> Text
apexName = normalizeName . getApex

-- | Whether a (normalized) name is the (normalized) apex or below it.
inZone :: Text -> Text -> Bool
inZone apex n = apex == n || apex == "." || ("." <> apex) `Text.isSuffixOf` n

handleQuestion :: Runtime -> AnswerLookup IO -> Handler
handleQuestion rt lookup Request{requestTransport = transport, requestMessage = DNS.DNSMessage{DNS.header = hdr, DNS.question = q}} = \respond -> do
    Prometheus.withLabel (cnt_messages $ counters rt) (transportLabel transport) Prometheus.incCounter
    answers <- traverse countingLookup q
    let rrs = concatMap answerRecords answers
    Prometheus.incCounter $ cnt_responses $ counters rt
    Prometheus.addCounter (cnt_rrs $ counters rt) (fromIntegral $ length rrs)
    respond $ respondAnswers answers
  where
    countingLookup :: AnswerLookup IO
    countingLookup q = do
        let fqdn = Text.decodeUtf8 $ DNS.qname q
        let qtype = Text.pack $ show $ DNS.qtype q
        Prometheus.withLabel (cnt_questions $ counters rt) (fqdn, qtype) Prometheus.incCounter
        lookup q
    respondAnswers :: [Answer] -> Response
    respondAnswers answers =
        let defaultHeader = DNS.header DNS.defaultResponse
            rcode = maybe DNS.NoErr answerRCode (listToMaybe answers)
         in RespondMessage $
                DNS.defaultResponse
                    { DNS.header =
                        defaultHeader
                            { DNS.identifier = DNS.identifier hdr
                            , DNS.flags = (DNS.flags defaultHeader){DNS.rcode = rcode}
                            }
                    , DNS.question = q
                    , DNS.answer = concatMap answerRecords answers
                    , DNS.authority = nub $ concatMap authorityRecords answers
                    }
