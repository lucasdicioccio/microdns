{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

{- | The ACME challenge zone of the microdns executable: enrolling tenants, what
their tokens open and what they do not, and the answers of the zone.
-}
module ChallengeSpec (
    challengeChecks,
    Enrolled (..),
    enrol,
    enrolGrant,
    withChallengeKeys,
) where

import Control.Concurrent (threadDelay)
import qualified Crypto.Hash.SHA256 as SHA256
import qualified Data.Aeson as Aeson
import Data.Aeson.Types (parseMaybe, (.:))
import Data.ByteString (ByteString)
import qualified Data.ByteString as ByteString
import qualified Data.ByteString.Base16 as Base16
import qualified Data.ByteString.Char8 as Char8
import Data.List (sort)
import Data.Maybe (fromMaybe)
import qualified Data.Text.Encoding as Text
import qualified Network.DNS as DNS
import Network.Socket (PortNumber)
import System.Exit (ExitCode (..))
import System.IO.Temp (withSystemTempDirectory)

import MicroDNS.Challenge
import MicroDNS.Handler (Apex (..))
import RegistrationSpec
import ServerSpec

challengeChecks :: [(String, IO Bool)]
challengeChecks =
    [ ("without --challengeApex there is no enrolment", switchedOff)
    , ("who may enrol a tenant", enrolments)
    , ("a tenant sets and deletes the values of its name, within bounds", ownName)
    , ("a tenant reaches nothing else, and nobody else reaches its name", isolation)
    , ("the answers of the zone", zoneAnswers)
    , ("a tenant's name and token work after a restart", restarts)
    , ("values expire, and do not need room among the other records", expiry)
    , ("tokens, keys and names stay out of the logs and the metrics", discretion)
    , ("microdns does not start with half a challenge zone", startRefusals)
    , ("the longest lifetime is an hour, the default ten minutes", pure $ map challengeLifetime [Nothing, Just 1, Just 3600, Just 3601] == [Just 600, Just 1, Just 3600, Nothing])
    , ("only a base64url SHA-256 digest is a challenge", pure $ map (validChallenge . DNS.RD_TXT) [one, "x", "", one <> "x", ByteString.take 42 one <> "="] == [True, False, False, False, False])
    , ("the zone keeps its NS and SOA names, with a short negative TTL", pure ownApexRecords)
    ]

-- | Two values such as an ACME client computes.
one, two :: ByteString
one = Char8.replicate 43 'a'
two = Char8.replicate 42 'B' <> "_"

-- | Makes keys in a directory, and the flags for a challenge zone.
withChallengeKeys :: FilePath -> IO [String]
withChallengeKeys dir = do
    flags <- withKeys dir
    (code, _, err) <- run ["keygen", "--privateKeyFile", dir <> "/challenge.jwk", "--publicKeysFile", dir <> "/challenge.jwks"]
    if code == ExitSuccess
        then pure $ flags <> ["--challengeApex", "challenges.example.com", "--challengeSigningKeyFile", dir <> "/challenge.jwk"]
        else error err

enrolGrant, broadGrant :: String
enrolGrant = "{\"apex\":\"challenges.example.com.\",\"name\":{\"suffix\":\"@\"},\"types\":[\"TXT\"],\"actions\":[\"enrol\"]}"
broadGrant = "{\"apex\":\"example.com.\",\"name\":{\"suffix\":\"@\"},\"types\":[\"A\",\"AAAA\",\"TXT\"],\"actions\":[\"set\",\"delete\",\"list\",\"enrol\"]}"

data Enrolled = Enrolled
    { enrolledName :: ByteString
    , enrolledLeaf :: ByteString
    , enrolledToken :: ByteString
    }
    deriving (Show, Eq)

-- | Makes a tenant with a token that may.
enrol :: PortNumber -> ByteString -> IO Enrolled
enrol webPort enroller = do
    got <- http webPort "POST" "/challenges/tenants" (bearer enroller)
    maybe (error $ "not enrolled: " <> show got) pure $ do
        (200, body) <- got
        o <- Aeson.decodeStrict body
        parseMaybe (\_ -> Enrolled <$> (Text.encodeUtf8 <$> o .: "name") <*> (Text.encodeUtf8 <$> o .: "leaf") <*> (Text.encodeUtf8 <$> o .: "token")) ()

-- | Runs microdns with a challenge zone, until it listens.
serving :: [String] -> (FilePath -> PortNumber -> PortNumber -> IO Bool) -> IO Bool
serving flags act = withChallenges withChallengeKeys flags act

withChallenges :: (FilePath -> IO [String]) -> [String] -> (FilePath -> PortNumber -> PortNumber -> IO Bool) -> IO Bool
withChallenges auth flags act = do
    port <- freePort
    webPort <- freePort
    withMicrodnsAuth auth ["A example.com. 192.0.2.1", "NS @ ns1.example.com.", "TXT *.example.com. \"wild\""] webPort port flags $ \dir mdns -> do
        _ <- untilJust mdns $ http webPort "GET" "/metrics" []
        act dir webPort port

path :: ByteString -> ByteString -> ByteString -> ByteString
path leaf value options = "/register/txt/" <> leaf <> value <> "?apex=challenges.example.com" <> options

-- | The values at a name, in any order.
values :: PortNumber -> String -> ByteString -> [ByteString] -> IO Bool
values port what name wanted = do
    got <- fmap (sort . map DNS.rdata . DNS.answer) <$> askUDP loopback port name DNS.TXT
    check (what <> ": wanted " <> show wanted <> ", got " <> show got) $ got == Just (sort $ map DNS.RD_TXT wanted)

switchedOff :: IO Bool
switchedOff =
    withChallenges withKeys [] $ \dir webPort port -> do
        enroller <- token dir ["--grant", enrolGrant]
        setter <- token dir ["--grant", broadGrant]
        and
            <$> sequence
                [ expect "no credentials" (404, "challenges-disabled") =<< http webPort "POST" "/challenges/tenants" []
                , expect "an enrolling token" (404, "challenges-disabled") =<< http webPort "POST" "/challenges/tenants" (bearer enroller)
                , status "names below are like any other" 200 =<< http webPort "POST" "/register/txt/x.challenges/any" (bearer setter)
                , values port "and answered" "x.challenges.example.com." ["any"]
                ]

enrolments :: IO Bool
enrolments =
    withChallenges (\dir -> (<>) <$> withChallengeKeys dir <*> writeSecret dir) [] $ \dir webPort _ -> do
        enroller <- token dir ["--grant", enrolGrant]
        broad <- token dir ["--grant", broadGrant]
        setter <- token dir ["--grant", "{\"apex\":\"challenges.example.com.\",\"name\":{\"suffix\":\"@\"},\"types\":[\"TXT\"],\"actions\":[\"set\",\"delete\",\"list\"]}"]
        exact <- token dir ["--grant", "{\"apex\":\"challenges.example.com.\",\"name\":{\"exact\":\"mine\"},\"types\":[\"TXT\"],\"actions\":[\"enrol\"]}"]
        once <- token dir ["--grant", enrolGrant, "--singleUse"]
        let attempt = http webPort "POST" "/challenges/tenants"
        a <- enrol webPort enroller
        b <- enrol webPort enroller
        c <- enrol webPort once
        and
            <$> sequence
                [ check ("names: " <> show (a, b, c)) $ all wellNamed [a, b, c] && enrolledLeaf a /= enrolledLeaf b
                , expect "a single-use token, again" (401, "replayed") =<< attempt (bearer once)
                , expect "no credentials" (403, "no-credentials") =<< attempt []
                , expect "an HMAC" (403, "disabled") =<< attempt [("x-microdns-hmac", Base16.encode $ SHA256.hmac "unsafe" "")]
                , expect "a token for another apex" (403, "not-covered") =<< attempt (bearer broad)
                , expect "a token that may only set" (403, "not-covered") =<< attempt (bearer setter)
                , expect "a token that picks the name" (403, "not-covered") =<< attempt (bearer exact)
                , expect "a tenant" (401, "bad-signature") =<< attempt (bearer $ enrolledToken a)
                , expect "an enrolling token sets nothing" (401, "bad-signature") =<< http webPort "POST" (path (enrolledLeaf a) ("/" <> one) "") (bearer enroller)
                ]
  where
    wellNamed e =
        enrolledName e == enrolledLeaf e <> ".challenges.example.com."
            && ByteString.length (enrolledLeaf e) == 32
            && Char8.all (`elem` ("0123456789abcdef" :: String)) (enrolledLeaf e)

ownName :: IO Bool
ownName =
    serving [] $ \dir webPort port -> do
        tenant <- enrol webPort =<< token dir ["--grant", enrolGrant]
        let post value options = http webPort "POST" (path (enrolledLeaf tenant) ("/" <> value) options) (bearer $ enrolledToken tenant)
            delete value = http webPort "DELETE" (path (enrolledLeaf tenant) value "") (bearer $ enrolledToken tenant)
            stored what = values port what (enrolledName tenant)
            fill c = Char8.replicate 43 c
        and
            <$> sequence
                [ status "the domain" 200 =<< post one "&mode=append"
                , status "its wildcard" 200 =<< post two "&mode=append"
                , stored "both" [one, two]
                , expect "not a challenge" (400, "bad-challenge") =<< post "hello" "&mode=append"
                , expect "too long a lifetime" (400, "bad-lifetime") =<< post one "&mode=append&lifetime=3601"
                , status "third" 200 =<< post (fill 'c') "&mode=append"
                , status "fourth" 200 =<< post (fill 'd') "&mode=append&lifetime=3600"
                , expect "fifth" (503, "too-many-values") =<< post (fill 'e') "&mode=append"
                , status "one of them again" 200 =<< post one "&mode=append"
                , expect "delete one" (200, "{\"deleted\":1}") =<< delete ("/" <> one)
                , stored "the others" [two, fill 'c', fill 'd']
                , status "without mode=append" 200 =<< post one ""
                , stored "replaced" [one]
                , expect "delete all" (200, "{\"deleted\":1}") =<< delete ""
                , stored "none" []
                ]

isolation :: IO Bool
isolation =
    withChallenges (\dir -> (<>) <$> withChallengeKeys dir <*> writeSecret dir) ["--debugListRegistrations"] $ \dir webPort port -> do
        enroller <- token dir ["--grant", enrolGrant]
        alice <- enrol webPort enroller
        mallory <- enrol webPort enroller
        operator <- token dir ["--grant", broadGrant]
        let asMallory = bearer $ enrolledToken mallory
            name = enrolledLeaf alice
            hmac message = [("x-microdns-hmac", Base16.encode $ SHA256.hmac "unsafe" message)]
            post p = http webPort "POST" p
            own = enrolledLeaf mallory
        and
            <$> sequence
                [ status "alice sets a value" 200 =<< post (path name ("/" <> one) "") (bearer $ enrolledToken alice)
                , expect "another tenant's name" (403, "not-covered") =<< post (path name ("/" <> two) "&mode=append") asMallory
                , expect "another tenant's name, in capitals" (403, "not-covered") =<< post (path (Char8.map upper name) ("/" <> two) "") asMallory
                , expect "another tenant's name, to delete" (403, "not-covered") =<< http webPort "DELETE" (path name "" "") asMallory
                , expect "a name below its own" (403, "not-covered") =<< post (path ("x." <> own) ("/" <> one) "") asMallory
                , expect "the apex of the zone" (403, "not-covered") =<< post ("/register/txt/challenges/" <> one <> "?apex=example.com") asMallory
                , expect "a wildcard" (403, "not-covered") =<< post (path "%2A" ("/" <> one) "") asMallory
                , expect "another type" (403, "not-covered") =<< post ("/register/a/" <> own <> "/192.0.2.7?apex=challenges.example.com") asMallory
                , expect "its own name from another apex" (403, "not-covered") =<< post ("/register/txt/" <> own <> ".challenges/" <> one <> "?apex=example.com") asMallory
                , expect "a name of the other zone" (401, "bad-signature") =<< post ("/register/txt/_acme-challenge/" <> one) asMallory
                , expect "the listing" (401, "bad-signature") =<< http webPort "GET" "/registrations" asMallory
                , expect "a token for the zone around" (401, "bad-signature") =<< post ("/register/txt/" <> name <> ".challenges/" <> two <> "?apex=example.com") (bearer operator)
                , expect "the same, to delete" (401, "bad-signature") =<< http webPort "DELETE" ("/register/txt/" <> name <> ".CHALLENGES?apex=example.com") (bearer operator)
                , expect "the HMAC" (403, "disabled") =<< post ("/register/txt/" <> name <> ".challenges/" <> two) (hmac $ name <> ".challenges")
                , expect "the HMAC, with the apex" (403, "disabled") =<< post (path name ("/" <> two) "") (hmac $ "challenges.example.com" <> name)
                , status "the HMAC elsewhere" 200 =<< post "/register/txt/other/two" (hmac "other")
                , values port "alice's value is as it was" (enrolledName alice) [one]
                , values port "mallory has none" (enrolledName mallory) []
                ]
  where
    upper c = if c >= 'a' && c <= 'f' then toEnum (fromEnum c - 32) else c

zoneAnswers :: IO Bool
zoneAnswers =
    serving [] $ \dir webPort port -> do
        tenant <- enrol webPort =<< token dir ["--grant", enrolGrant]
        let ask = askUDP loopback port
            soa = [("challenges.example.com.", 10, DNS.RD_SOA "ns1.example.com." "hostmaster@challenges.example.com." 1 3600 600 86400 10)]
            gives what (rcode, answers, authority) got =
                check (what <> ": got " <> show got) $ fmap (\m -> (DNS.rcode $ DNS.flags $ DNS.header m, map brief $ DNS.answer m, map brief $ DNS.authority m)) got == Just (rcode, answers, authority)
            brief rr = (DNS.rrname rr, DNS.rrttl rr, DNS.rdata rr)
        and
            <$> sequence
                [ gives "a tenant without a value" (DNS.NameErr, [], soa) =<< ask (enrolledName tenant) DNS.TXT
                , status "set" 200 =<< http webPort "POST" (path (enrolledLeaf tenant) ("/" <> one) "") (bearer $ enrolledToken tenant)
                , gives "a tenant with one" (DNS.NoErr, [(enrolledName tenant, 10, DNS.RD_TXT one)], []) =<< ask (enrolledName tenant) DNS.TXT
                , gives "another type" (DNS.NoErr, [], soa) =<< ask (enrolledName tenant) DNS.A
                , gives "a name that is nobody's, despite the wildcard around the zone" (DNS.NameErr, [], soa) =<< ask "nobody.challenges.example.com." DNS.TXT
                , gives "the name servers, those of the zone around" (DNS.NoErr, [("challenges.example.com.", 300, DNS.RD_NS "ns1.example.com.")], []) =<< ask "challenges.example.com." DNS.NS
                , gives "the zone around" (DNS.NoErr, [("example.com.", 300, DNS.RD_A "192.0.2.1")], []) =<< ask "example.com." DNS.A
                , gives "its wildcard" (DNS.NoErr, [("xchallenges.example.com.", 300, DNS.RD_TXT "wild")], []) =<< ask "xchallenges.example.com." DNS.TXT
                ]

restarts :: IO Bool
restarts = withSystemTempDirectory "microdns-test" $ \keys -> do
    flags <- withChallengeKeys keys
    let start = withChallenges (const $ pure flags) []
        set webPort tenant = http webPort "POST" (path (enrolledLeaf tenant) ("/" <> one) "") (bearer $ enrolledToken tenant)
    enroller <- token keys ["--grant", enrolGrant]
    let saved = keys <> "/tenant"
    before <- start $ \_ webPort _ -> do
        tenant <- enrol webPort enroller
        ByteString.writeFile saved $ Char8.unwords [enrolledName tenant, enrolledLeaf tenant, enrolledToken tenant]
        status "before" 200 =<< set webPort tenant
    after <- start $ \_ webPort port -> do
        content <- Char8.words <$> ByteString.readFile saved
        let tenant = case content of
                [n, l, t] -> Enrolled n l t
                _ -> error "tenant file"
        and
            <$> sequence
                [ values port "the value is lost" (enrolledName tenant) []
                , status "the token is not" 200 =<< set webPort tenant
                , values port "nor the name" (enrolledName tenant) [one]
                ]
    pure $ before && after

expiry :: IO Bool
expiry =
    serving ["--maxDynamicRecords", "1"] $ \dir webPort port -> do
        tenant <- enrol webPort =<< token dir ["--grant", enrolGrant]
        operator <- token dir ["--grant", broadGrant]
        let post value options = http webPort "POST" (path (enrolledLeaf tenant) ("/" <> value) options) (bearer $ enrolledToken tenant)
        before <-
            sequence
                [ status "the other records" 200 =<< http webPort "POST" "/register/txt/a/x" (bearer operator)
                , expect "are full" (503, "too-many-records") =<< http webPort "POST" "/register/txt/b/x" (bearer operator)
                , status "a value for long" 200 =<< post one "&mode=append"
                , status "a value for two seconds" 200 =<< post two "&mode=append&lifetime=2"
                , values port "both" (enrolledName tenant) [one, two]
                ]
        threadDelay 2_100_000
        after <- values port "one is left" (enrolledName tenant) [one]
        pure $ and before && after

discretion :: IO Bool
discretion =
    serving [] $ \dir webPort port -> do
        enroller <- token dir ["--grant", enrolGrant]
        tenant <- enrol webPort enroller
        _ <- http webPort "POST" (path (enrolledLeaf tenant) ("/" <> one) "") (bearer $ enrolledToken tenant)
        _ <- askUDP loopback port (enrolledName tenant) DNS.TXT
        _ <- askUDP loopback port "made-up.Challenges.example.com." DNS.TXT
        _ <- askUDP loopback port "example.com." DNS.A
        metrics <- maybe "" snd <$> http webPort "GET" "/metrics" []
        logs <- ByteString.readFile $ dir <> "/log"
        private <- ByteString.readFile $ dir <> "/challenge.jwk"
        let secretPart = fromMaybe (error "no private part") $ Aeson.decodeStrict private >>= parseMaybe (.: "d")
            secrets = Text.encodeUtf8 secretPart : concatMap (drop 1 . Char8.split '.') [enroller, enrolledToken tenant]
        and
            <$> sequence
                [ check "secrets in the logs or the metrics" $ not $ any (\s -> any (s `ByteString.isInfixOf`) [logs, metrics]) secrets
                , check "the enrolment is in the logs" $ "EnrolmentSuccess" `ByteString.isInfixOf` logs
                , check "a name of the zone in the metrics" $ not $ any (`ByteString.isInfixOf` metrics) [enrolledLeaf tenant, "made-up"]
                , check "the questions of the zone together" $ "dns_questions{fqdn=\"*.challenges.example.com.\",type=\"TXT\"} 2" `ByteString.isInfixOf` metrics
                , check "the others by name" $ "dns_questions{fqdn=\"example.com.\",type=\"A\"} 1" `ByteString.isInfixOf` metrics
                , check "enrolments counted" $ "dyn_enrolments{status=\"success\"} 1" `ByteString.isInfixOf` metrics
                ]

startRefusals :: IO Bool
startRefusals = withSystemTempDirectory "microdns-test" $ \dir -> do
    flags <- withChallengeKeys dir
    let web = take 4 flags
        apex a = ["--challengeApex", a]
        key k = ["--challengeSigningKeyFile", dir <> "/" <> k]
    and
        <$> traverse
            (uncurry $ stopsSaying dir)
            [ ("go together", web <> apex "challenges.example.com")
            , ("go together", web <> key "challenge.jwk")
            , ("needs them", web <> ["--challengeTokenDays", "10"])
            , ("--webTokenKeysFile", apex "challenges.example.com" <> key "challenge.jwk")
            , ("one of the web API's keys", web <> apex "challenges.example.com" <> key "private.jwk")
            , ("--challengeSigningKeyFile", web <> apex "challenges.example.com" <> key "challenge.jwks")
            , ("not a valid apex", web <> apex "chal lenges" <> key "challenge.jwk")
            , ("--challengeTokenDays", flags <> ["--challengeTokenDays", "0"])
            , ("another zone below it", web <> apex "sub.example.com" <> key "challenge.jwk")
            ]

ownApexRecords :: Bool
ownApexRecords =
    zoneRecords (Apex "c.example.") [Apex "example."] file
        == [ rr "c.example." DNS.NS 300 $ DNS.RD_NS "ns.c.example."
           , rr "c.example." DNS.SOA 10 $ DNS.RD_SOA "ns.c.example." "me.example." 1 2 3 4 10
           , rr "ns.c.example." DNS.A 300 $ DNS.RD_A "192.0.2.1"
           ]
  where
    file =
        [ rr "c.example." DNS.NS 300 $ DNS.RD_NS "ns.c.example."
        , rr "c.example." DNS.SOA 300 $ DNS.RD_SOA "ns.c.example." "me.example." 1 2 3 4 300
        , rr "ns.c.example." DNS.A 300 $ DNS.RD_A "192.0.2.1"
        , rr "example." DNS.NS 300 $ DNS.RD_NS "ns.example."
        , rr "xc.example." DNS.A 300 $ DNS.RD_A "192.0.2.2"
        ]
    rr name typ ttl = DNS.ResourceRecord name typ DNS.classIN ttl
