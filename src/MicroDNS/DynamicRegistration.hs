{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE KindSignatures #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeOperators #-}

module MicroDNS.DynamicRegistration where

import Control.Monad (when)
import Control.Monad.IO.Class (liftIO)
import Data.Aeson (ToJSON)
import Data.Char (isDigit)
import qualified Data.ByteString.Lazy as LByteString
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef)
import Data.IP as IP
import Data.Text (Text)
import qualified Data.Text as Text
import qualified Data.Text.Encoding as Text
import qualified Data.Text.Read as Text
import GHC.Generics (Generic)
import GHC.TypeLits (Symbol)
import Net.IPv4 as IPv4
import Net.IPv6 as IPv6
import qualified Network.DNS as DNS
import Network.Socket (SockAddr)
import Prod.Background as Background
import Prod.Tracer (Tracer (..), contramap)
import qualified Prod.Tracer as Tracer
import qualified Prometheus as Prometheus
import Servant
import Servant.Server

import MicroDNS.Authorization
import MicroDNS.Challenge
import MicroDNS.Handler (Apex (..), apexFromText, apexName, inZone, normalizeName)
import MicroDNS.IPAddress (ipv4ToIP)
import MicroDNS.RecordStore (Limits, Seconds, Store, StoreError (..))
import qualified MicroDNS.RecordStore as Store
import MicroDNS.Token (RecordType (..))

type Api =
    AutoRegisterApi
        :<|> RegisterTextApi
        :<|> RegisterAApi
        :<|> RegisterAAAAApi
        :<|> DeleteSetApi "txt"
        :<|> DeleteValueApi "txt"
        :<|> DeleteSetApi "a"
        :<|> DeleteValueApi "a"
        :<|> DeleteSetApi "aaaa"
        :<|> DeleteValueApi "aaaa"
        :<|> ListRegistrationsApi
        :<|> EnrolApi

type DNSLeafName = Text

type AutoRegisterApi =
    Summary "registers a unique A record"
        :> "register"
        :> "auto"
        :> Capture "dns-leaf" DNSLeafName
        :> QueryParam "apex" Text
        :> QueryParam "mode" Text
        :> QueryParam "lifetime" Text
        :> RemoteHost
        :> Header "x-forwarded-for" Text
        :> Header "Authorization" Text
        :> Header "x-microdns-hmac" ChallengeAttempt
        :> Post '[JSON] AutoRegistrationResult

type RegisterTextApi =
    Summary "registers a TXT (e.g., for an ACME challenge)"
        :> "register"
        :> "txt"
        :> Capture "dns-leaf" DNSLeafName
        :> Capture "token" Text
        :> QueryParam "apex" Text
        :> QueryParam "mode" Text
        :> QueryParam "lifetime" Text
        :> Header "Authorization" Text
        :> Header "x-microdns-hmac" ChallengeAttempt
        :> Post '[JSON] (DNSLeafName, Text)

type RegisterAApi =
    Summary "registers a A"
        :> "register"
        :> "a"
        :> Capture "dns-leaf" DNSLeafName
        :> Capture "token" Text
        :> QueryParam "apex" Text
        :> QueryParam "mode" Text
        :> QueryParam "lifetime" Text
        :> Header "Authorization" Text
        :> Header "x-microdns-hmac" ChallengeAttempt
        :> Post '[JSON] (DNSLeafName, Text)

type RegisterAAAAApi =
    Summary "registers a AAAA"
        :> "register"
        :> "aaaa"
        :> Capture "dns-leaf" DNSLeafName
        :> Capture "token" Text
        :> QueryParam "apex" Text
        :> QueryParam "mode" Text
        :> QueryParam "lifetime" Text
        :> Header "Authorization" Text
        :> Header "x-microdns-hmac" ChallengeAttempt
        :> Post '[JSON] (DNSLeafName, Text)

type DeleteSetApi (typ :: Symbol) =
    Summary "deletes the records of a name and type"
        :> "register"
        :> typ
        :> Capture "dns-leaf" DNSLeafName
        :> QueryParam "apex" Text
        :> Header "Authorization" Text
        :> Header "x-microdns-hmac" ChallengeAttempt
        :> Delete '[JSON] DeletionResult

type DeleteValueApi (typ :: Symbol) =
    Summary "deletes one record of a name and type"
        :> "register"
        :> typ
        :> Capture "dns-leaf" DNSLeafName
        :> Capture "token" Text
        :> QueryParam "apex" Text
        :> Header "Authorization" Text
        :> Header "x-microdns-hmac" ChallengeAttempt
        :> Delete '[JSON] DeletionResult

type ListRegistrationsApi =
    Summary "list registrations"
        :> "registrations"
        :> Header "Authorization" Text
        :> Header "x-microdns-hmac" ChallengeAttempt
        :> Get '[JSON] Registrations

type EnrolApi =
    Summary "makes a tenant of the ACME challenge zone"
        :> "challenges"
        :> "tenants"
        :> Header "Authorization" Text
        :> Header "x-microdns-hmac" ChallengeAttempt
        :> Post '[JSON] (Headers '[Header "Cache-Control" Text] EnrolmentResult)

type ChallengeAttempt = Text

data AutoRegistrationResult
    = AutoRegistrationResult
    { registeredLeaf :: DNSLeafName
    , registeredIP :: Text
    }
    deriving (Show, Generic)
instance ToJSON AutoRegistrationResult

-- | How many records a deletion found; none is not an error.
newtype DeletionResult
    = DeletionResult
    { deleted :: Int
    }
    deriving (Show, Generic)
instance ToJSON DeletionResult

{- | The name to delegate to, its leaf and apex for the @/register/txt@ routes,
and the token for them, until a date in seconds since 1970. No 'Show': it has
the token.
-}
data EnrolmentResult
    = EnrolmentResult
    { name :: Text
    , leaf :: DNSLeafName
    , apex :: Text
    , token :: Text
    , expires :: Integer
    }
    deriving (Generic)
instance ToJSON EnrolmentResult

data RegistrationFailedReason
    = AuthError Method AuthError
    | ProxiedError
    | IPLookupError
    | IPParsingError
    | LeafNameError
    | RecordTypeError
    | ModeError
    | LifetimeError
    | StoreFull StoreError
    | ListingDisabled
    | -- | not what an ACME challenge looks like, in the challenge zone
      NotAChallenge
    | ChallengesDisabled
    | SigningError
    deriving (Show)

data Registrations
    = Registrations
    { registrations :: [String]
    }
    deriving (Show, Generic)
instance ToJSON Registrations

data Trace
    = RegistrationSuccess Authority DNS.ResourceRecord
    | RegistrationFailed RegistrationFailedReason
    | DeletionSuccess Authority DNSLeafName RecordType Int
    | DeletionFailed RegistrationFailedReason
    | EnrolmentSuccess Authority DNSLeafName
    | EnrolmentFailed RegistrationFailedReason
    deriving (Show)

data Counters
    = Counters
    { cnt_registrations :: Prometheus.Vector Text Prometheus.Counter
    , cnt_deletions :: Prometheus.Vector Text Prometheus.Counter
    , cnt_enrolments :: Prometheus.Vector Text Prometheus.Counter
    , cnt_records :: Prometheus.Gauge
    , cnt_auth :: Prometheus.Vector (Text, Text) Prometheus.Counter
    }

initCounters :: IO Counters
initCounters =
    Counters
        <$> Prometheus.register
            ( Prometheus.vector
                ("status")
                (Prometheus.counter (Prometheus.Info "dyn_registrations" "number of DNS registrations"))
            )
        <*> Prometheus.register
            ( Prometheus.vector
                "status"
                (Prometheus.counter (Prometheus.Info "dyn_deletions" "number of requests to delete DNS registrations"))
            )
        <*> Prometheus.register
            ( Prometheus.vector
                "status"
                (Prometheus.counter (Prometheus.Info "dyn_enrolments" "number of requests to make a tenant of the ACME challenge zone"))
            )
        <*> Prometheus.register
            (Prometheus.gauge (Prometheus.Info "dyn_records" "number of DNS records"))
        <*> Prometheus.register
            ( Prometheus.vector
                ("method", "outcome")
                (Prometheus.counter (Prometheus.Info "dyn_auth" "number of registration API requests authorized, or refused and why"))
            )

-- | Whether @GET /registrations@ shows records, a debugging help.
data Listing = ListingOff | ListingOn
    deriving (Eq, Show)

data Runtime = Runtime
    { dnsApex :: Apex
    , listing :: Listing
    , authenticator :: Authenticator
    , counters :: Counters
    , limits :: Limits
    , store :: IORef Store
    , tracer :: Tracer IO Trace
    , background :: BackgroundVal ()
    , challengeZone :: Maybe ChallengeZone
    -- ^ the names in it have their own tokens, store and limits
    }

initRuntime :: Tracer IO Trace -> Authenticator -> Listing -> Limits -> Maybe ChallengeZone -> Apex -> IO Runtime
initRuntime tracer auth listing limits challenges apex = do
    counters <- initCounters
    store <- newIORef Store.emptyStore
    bkg <- backgroundLoop Tracer.silent () (sweepStores counters $ store : maybe [] (pure . zoneStore) challenges) 5000000
    pure $ Runtime apex listing auth counters limits store tracer bkg challenges
  where
    -- frees the memory of expired records, which are not read anyway
    sweepStores counters stores = do
        date <- Store.now
        counts <- traverse (sweepStore date) stores
        Prometheus.setGauge (cnt_records counters) $ fromIntegral $ sum counts

    sweepStore date store =
        atomicModifyIORef' store $ \old ->
            let swept = Store.sweep date old in (swept, Store.size swept)

readRRs :: Runtime -> IO [DNS.ResourceRecord]
readRRs rt = Store.records <$> Store.now <*> readIORef (store rt)

handleDynamicRegistration :: Runtime -> Server Api
handleDynamicRegistration runtime =
    handleAutoRegister runtime
        :<|> handleTextRegister runtime
        :<|> handleARegister runtime
        :<|> handleAAAARegister runtime
        :<|> handleDeleteSet runtime TXT
        :<|> handleDeleteValue runtime TXT
        :<|> handleDeleteSet runtime A
        :<|> handleDeleteValue runtime A
        :<|> handleDeleteSet runtime AAAA
        :<|> handleDeleteValue runtime AAAA
        :<|> handleListRegistrations runtime
        :<|> handleEnrol runtime

handleAutoRegister :: Runtime -> DNSLeafName -> Maybe Text -> Maybe Text -> Maybe Text -> SockAddr -> Maybe Text -> Maybe Text -> Maybe ChallengeAttempt -> Handler AutoRegistrationResult
handleAutoRegister rt _ _ _ _ _ (Just _) _ _ =
    failRequest rt Registering "error" ProxiedError err400
handleAutoRegister rt dnsleaf apex mode lifetime sockaddr Nothing authorization hmac =
    case fst <$> IP.fromSockAddr sockaddr of
        Nothing -> failRequest rt Registering "error" IPLookupError err500
        Just ip -> do
            let (typ, rdata) = ipRecord ip
            register rt (Credentials authorization hmac) typ apex dnsleaf (Options mode lifetime) $ Just rdata
            pure $ AutoRegistrationResult dnsleaf (Text.pack $ show ip)

handleDeleteSet :: Runtime -> RecordType -> DNSLeafName -> Maybe Text -> Maybe Text -> Maybe ChallengeAttempt -> Handler DeletionResult
handleDeleteSet rt typ dnsleaf apex authorization hmac =
    unregister rt (Credentials authorization hmac) typ apex dnsleaf Nothing

handleDeleteValue :: Runtime -> RecordType -> DNSLeafName -> Text -> Maybe Text -> Maybe Text -> Maybe ChallengeAttempt -> Handler DeletionResult
handleDeleteValue rt typ dnsleaf textval apex authorization hmac =
    unregister rt (Credentials authorization hmac) typ apex dnsleaf $ Just $ parseValue typ textval

handleTextRegister :: Runtime -> DNSLeafName -> Text -> Maybe Text -> Maybe Text -> Maybe Text -> Maybe Text -> Maybe ChallengeAttempt -> Handler (DNSLeafName, Text)
handleTextRegister = handleRegister TXT

handleARegister :: Runtime -> DNSLeafName -> Text -> Maybe Text -> Maybe Text -> Maybe Text -> Maybe Text -> Maybe ChallengeAttempt -> Handler (DNSLeafName, Text)
handleARegister = handleRegister A

handleAAAARegister :: Runtime -> DNSLeafName -> Text -> Maybe Text -> Maybe Text -> Maybe Text -> Maybe Text -> Maybe ChallengeAttempt -> Handler (DNSLeafName, Text)
handleAAAARegister = handleRegister AAAA

handleRegister :: RecordType -> Runtime -> DNSLeafName -> Text -> Maybe Text -> Maybe Text -> Maybe Text -> Maybe Text -> Maybe ChallengeAttempt -> Handler (DNSLeafName, Text)
handleRegister typ rt dnsleaf textval apex mode lifetime authorization hmac = do
    register rt (Credentials authorization hmac) typ apex dnsleaf (Options mode lifetime) $ parseValue typ textval
    pure (dnsleaf, textval)

-- | Reads the value of a URL; 'Nothing' when it is not an address.
parseValue :: RecordType -> Text -> Maybe DNS.RData
parseValue typ textval = case typ of
    TXT -> Just $ DNS.RD_TXT $ Text.encodeUtf8 textval
    A -> snd . ipRecord . ipv4ToIP <$> IPv4.decode textval
    AAAA -> snd . ipRecord . IP.IPv6 . IP.fromHostAddress6 . IPv6.toWord32s <$> IPv6.decode textval

ipRecord :: IP.IP -> (RecordType, DNS.RData)
ipRecord (IP.IPv4 ip) = (A, DNS.RD_A ip)
ipRecord (IP.IPv6 ip) = (AAAA, DNS.RD_AAAA ip)

-- | The optional parameters of a registration, as given.
data Options = Options
    { optionMode :: Maybe Text
    , optionLifetime :: Maybe Text
    }

-- | Whether to add to the records of the same name and type, or replace them.
parseAppending :: Maybe Text -> Maybe Bool
parseAppending mode = case mode of
    Nothing -> Just False
    Just "replace" -> Just False
    Just "append" -> Just True
    Just _ -> Nothing

-- | Whole seconds, from 1 to 999999999 (some 30 years).
parseLifetime :: Text -> Maybe Seconds
parseLifetime txt
    | Text.length txt <= 9 && Text.all isDigit txt
    , Right (seconds, "") <- Text.decimal txt
    , seconds > (0 :: Int) =
        Just $ fromIntegral seconds
    | otherwise = Nothing

-- | Where the records of a name are, and on which conditions.
data Target = Target
    { targetAuthenticator :: Authenticator
    , targetStore :: IORef Store
    , targetLimits :: Limits
    , targetLifetime :: Maybe Seconds -> Maybe (Maybe Seconds)
    -- ^ the lifetime of a record, from the one asked, unless it is refused
    , targetAccepts :: DNS.RData -> Bool
    }

{- | Decided by the whole name, however it is split between leaf and apex: no
other token, nor the HMAC, touches the names of the challenge zone.
-}
targetOf :: Runtime -> Maybe Text -> DNSLeafName -> Target
targetOf rt apex leaf =
    case challengeZone rt of
        Just zone
            | inZone (apexName $ zoneApex zone) fullName ->
                Target (zoneAuthenticator zone) (zoneStore zone) challengeLimits (fmap Just . challengeLifetime) validChallenge
        _ -> Target (authenticator rt) (store rt) (limits rt) Just (const True)
  where
    fullName = normalizeName $ Text.encodeUtf8 leaf <> "." <> getApex (maybe (dnsApex rt) apexFromText apex)

{- | Authorizes a registration, then checks its leaf, its value ('Nothing' when
it is not an address) and its options, then stores it.
-}
register :: Runtime -> Credentials -> RecordType -> Maybe Text -> DNSLeafName -> Options -> Maybe DNS.RData -> Handler ()
register rt creds typ apex leaf options value = do
    auth <- authorized rt Registering creds =<< liftIO (authorizeSet (targetAuthenticator target) (dnsApex rt) creds typ apex leaf)
    rejectInvalidLeaf rt leaf
    rdata <- orFail IPParsingError err400 value
    _ <- orFail NotAChallenge err400{errBody = "bad-challenge"} $ if targetAccepts target rdata then Just () else Nothing
    appending <- orFail ModeError err400{errBody = "bad-mode"} $ parseAppending $ optionMode options
    lifetime <- orFail LifetimeError err400{errBody = "bad-lifetime"} $ targetLifetime target =<< traverse parseLifetime (optionLifetime options)
    date <- liftIO Store.now
    (record, update) <- orFail RecordTypeError err500 $ setRecord auth appending ((date +) <$> lifetime) rdata
    stored <- liftIO $ atomicModifyIORef' (targetStore target) $ \old ->
        either (\err -> (old, Left err)) (\new -> (new, Right ())) $ update (targetLimits target) date old
    case stored of
        Left err -> failRequest rt Registering "error" (StoreFull err) err503{errBody = storeErrorLabel err}
        Right () -> liftIO $ do
            Prometheus.withLabel (cnt_registrations $ counters rt) "success" Prometheus.incCounter
            runTracer (tracer rt) $ RegistrationSuccess (authorizedBy auth) record
  where
    target = targetOf rt apex leaf

    orFail reason err = maybe (failRequest rt Registering "error" reason err) pure

    storeErrorLabel TooManyRecords = "too-many-records"
    storeErrorLabel TooManyValues = "too-many-values"

{- | Authorizes a deletion, then checks its value, if it has one, then deletes
that value, or the whole set without one.
-}
unregister :: Runtime -> Credentials -> RecordType -> Maybe Text -> DNSLeafName -> Maybe (Maybe DNS.RData) -> Handler DeletionResult
unregister rt creds typ apex leaf value = do
    auth <- authorized rt Deleting creds =<< liftIO (authorizeDelete (targetAuthenticator target) (dnsApex rt) creds typ apex leaf)
    rdata <- maybe (failRequest rt Deleting "error" IPParsingError err400) pure $ sequenceA value
    liftIO $ do
        date <- Store.now
        count <- atomicModifyIORef' (targetStore target) $ deleteRecords auth rdata date
        Prometheus.withLabel (cnt_deletions $ counters rt) "success" Prometheus.incCounter
        runTracer (tracer rt) $ DeletionSuccess (authorizedBy auth) leaf typ count
        pure $ DeletionResult count
  where
    target = targetOf rt apex leaf

-- | Answers 404 without a challenge zone, before looking at the credentials.
handleEnrol :: Runtime -> Maybe Text -> Maybe ChallengeAttempt -> Handler (Headers '[Header "Cache-Control" Text] EnrolmentResult)
handleEnrol rt authorization hmac = do
    zone <- maybe (failRequest rt Enrolling "disabled" ChallengesDisabled err404{errBody = "challenges-disabled"}) pure $ challengeZone rt
    let creds = Credentials authorization hmac
    drawn <- liftIO newTenantLeaf
    auth <- authorized rt Enrolling creds =<< liftIO (authorizeEnrol (authenticator rt) (zoneApex zone) creds drawn)
    tenant <- either (const $ failRequest rt Enrolling "error" SigningError err500) pure =<< liftIO (issueTenant zone auth)
    liftIO $ do
        Prometheus.withLabel (cnt_enrolments $ counters rt) "success" Prometheus.incCounter
        runTracer (tracer rt) $ EnrolmentSuccess (authorizedBy auth) drawn
    pure $
        addHeader "no-store" $
            EnrolmentResult
                { name = tenantName tenant
                , leaf = tenantLeaf tenant
                , apex = Text.decodeUtf8 $ getApex $ zoneApex zone
                , token = tenantToken tenant
                , expires = floor $ tenantTokenExpiry tenant
                }

{- | Without 'ListingOn', always the same 404. The credentials are not looked at,
so the answer does not tell whether they are good, and a single-use token is
not used up.
-}
handleListRegistrations :: Runtime -> Maybe Text -> Maybe ChallengeAttempt -> Handler Registrations
handleListRegistrations rt authorization hmac = do
    when (listing rt == ListingOff) $
        failRequest rt Registering "listing-disabled" ListingDisabled err404{errBody = "listing-disabled"}
    let creds = Credentials authorization hmac
    auth <- authorized rt Registering creds =<< liftIO (authorizeList (authenticator rt) creds)
    Registrations . map show . listRecords auth <$> liftIO (readRRs rt)

{- | Goes on with an authorization, or refuses the request. Refused tokens get
the errors of RFC 6750; the word in the body says what is wrong, never what
the token holds.
-}
authorized :: Runtime -> Operation -> Credentials -> Either AuthError a -> Handler a
authorized rt operation creds result = do
    liftIO $ Prometheus.withLabel (cnt_auth $ counters rt) (Text.pack $ show method, outcome) Prometheus.incCounter
    case result of
        Right a -> pure a
        Left err -> failRequest rt operation "auth-error" (AuthError method err) $ response err
  where
    method = credentialsMethod creds
    outcome = either authErrorLabel (const "authorized") result
    reason = LByteString.fromStrict $ Text.encodeUtf8 outcome

    response :: AuthError -> ServerError
    response err = case err of
        TokenRefused _ -> challenge "invalid_token" err401
        TokenReplayed -> challenge "invalid_token" err401
        NotCovered -> challenge "insufficient_scope" err403
        NameRefused -> err400{errBody = reason}
        TooManyUsedTokens -> err503{errBody = reason}
        _ -> err403{errBody = reason}

    challenge code status =
        status
            { errBody = reason
            , errHeaders = [("WWW-Authenticate", "Bearer error=\"" <> code <> "\", error_description=\"" <> Text.encodeUtf8 outcome <> "\"")]
            }

-- | What a failure is counted and traced as; listing counts as registering.
data Operation = Registering | Deleting | Enrolling

failRequest :: Runtime -> Operation -> Text -> RegistrationFailedReason -> ServerError -> Handler a
failRequest rt operation status reason err = do
    liftIO $ do
        Prometheus.withLabel (counter $ counters rt) status Prometheus.incCounter
        runTracer (tracer rt) $ failed reason
    throwError err
  where
    (counter, failed) = case operation of
        Registering -> (cnt_registrations, RegistrationFailed)
        Deleting -> (cnt_deletions, DeletionFailed)
        Enrolling -> (cnt_enrolments, EnrolmentFailed)

{- | A leaf may start with the wildcard label @*@ (e.g., @*@ or @*.tun@), which
then answers for any name below it with no more specific record.  A @*@
anywhere else is refused.
-}
validLeaf :: DNSLeafName -> Bool
validLeaf leaf =
    let rest = case Text.stripPrefix "*" leaf of
            Just r | Text.null r || "." `Text.isPrefixOf` r -> r
            _ -> leaf
     in not ("*" `Text.isInfixOf` rest)

rejectInvalidLeaf :: Runtime -> DNSLeafName -> Handler ()
rejectInvalidLeaf rt leaf
    | validLeaf leaf = pure ()
    | otherwise = failRequest rt Registering "error" LeafNameError err400
