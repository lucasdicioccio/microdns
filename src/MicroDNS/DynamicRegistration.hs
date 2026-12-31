{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeOperators #-}

module MicroDNS.DynamicRegistration where

import Control.Monad.IO.Class (liftIO)
import Data.Aeson (ToJSON)
import qualified Data.ByteString.Lazy as LByteString
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef)
import Data.IP as IP
import Data.Text (Text)
import qualified Data.Text as Text
import qualified Data.Text.Encoding as Text
import GHC.Generics (Generic)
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
import MicroDNS.Handler (Apex (..))
import MicroDNS.IPAddress (ipv4ToIP)
import MicroDNS.Token (RecordType (..))

type Api =
    AutoRegisterApi
        :<|> RegisterTextApi
        :<|> RegisterAApi
        :<|> RegisterAAAAApi
        :<|> ListRegistrationsApi

type DNSLeafName = Text

type AutoRegisterApi =
    Summary "registers a unique A record"
        :> "register"
        :> "auto"
        :> Capture "dns-leaf" DNSLeafName
        :> QueryParam "apex" Text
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
        :> Header "Authorization" Text
        :> Header "x-microdns-hmac" ChallengeAttempt
        :> Post '[JSON] (DNSLeafName, Text)

type ListRegistrationsApi =
    Summary "list registrations"
        :> "registrations"
        :> Header "Authorization" Text
        :> Header "x-microdns-hmac" ChallengeAttempt
        :> Get '[JSON] Registrations

type ChallengeAttempt = Text

data AutoRegistrationResult
    = AutoRegistrationResult
    { registeredLeaf :: DNSLeafName
    , registeredIP :: Text
    }
    deriving (Show, Generic)
instance ToJSON AutoRegistrationResult

data RegistrationFailedReason
    = AuthError Method AuthError
    | ProxiedError
    | IPLookupError
    | IPParsingError
    | LeafNameError
    | RecordTypeError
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
    deriving (Show)

data Counters
    = Counters
    { cnt_registrations :: Prometheus.Vector Text Prometheus.Counter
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
            (Prometheus.gauge (Prometheus.Info "dyn_records" "number of DNS records"))
        <*> Prometheus.register
            ( Prometheus.vector
                ("method", "outcome")
                (Prometheus.counter (Prometheus.Info "dyn_auth" "number of registration API requests authorized, or refused and why"))
            )

data Runtime = Runtime
    { dnsApex :: Apex
    , authenticator :: Authenticator
    , counters :: Counters
    , rrs :: IORef [DNS.ResourceRecord]
    , tracer :: Tracer IO Trace
    , background :: BackgroundVal ()
    }

initRuntime :: Tracer IO Trace -> Authenticator -> Apex -> IO Runtime
initRuntime tracer auth apex = do
    counters <- initCounters
    rrs <- newIORef []
    let updateCounters = Prometheus.setGauge (cnt_records counters) . fromIntegral . length =<< readIORef rrs
    bkg <- backgroundLoop Tracer.silent () updateCounters 5000000
    pure $ Runtime apex auth counters rrs tracer bkg

readRRs :: Runtime -> IO [DNS.ResourceRecord]
readRRs = readIORef . rrs

handleDynamicRegistration :: Runtime -> Server Api
handleDynamicRegistration runtime =
    handleAutoRegister runtime
        :<|> handleTextRegister runtime
        :<|> handleARegister runtime
        :<|> handleAAAARegister runtime
        :<|> handleListRegistrations runtime

handleAutoRegister :: Runtime -> DNSLeafName -> Maybe Text -> SockAddr -> Maybe Text -> Maybe Text -> Maybe ChallengeAttempt -> Handler AutoRegistrationResult
handleAutoRegister rt _ _ _ (Just _) _ _ =
    failRegistration rt "error" ProxiedError err400
handleAutoRegister rt dnsleaf apex sockaddr Nothing authorization hmac =
    case fst <$> IP.fromSockAddr sockaddr of
        Nothing -> failRegistration rt "error" IPLookupError err500
        Just ip -> do
            let (typ, rdata) = ipRecord ip
            register rt (Credentials authorization hmac) typ apex dnsleaf $ Just rdata
            pure $ AutoRegistrationResult dnsleaf (Text.pack $ show ip)

handleTextRegister :: Runtime -> DNSLeafName -> Text -> Maybe Text -> Maybe Text -> Maybe ChallengeAttempt -> Handler (DNSLeafName, Text)
handleTextRegister rt dnsleaf textval apex authorization hmac = do
    register rt (Credentials authorization hmac) TXT apex dnsleaf $ Just $ DNS.RD_TXT $ Text.encodeUtf8 textval
    pure (dnsleaf, textval)

handleARegister :: Runtime -> DNSLeafName -> Text -> Maybe Text -> Maybe Text -> Maybe ChallengeAttempt -> Handler (DNSLeafName, Text)
handleARegister rt dnsleaf textval apex authorization hmac = do
    register rt (Credentials authorization hmac) A apex dnsleaf $
        snd . ipRecord . ipv4ToIP <$> IPv4.decode textval
    pure (dnsleaf, textval)

handleAAAARegister :: Runtime -> DNSLeafName -> Text -> Maybe Text -> Maybe Text -> Maybe ChallengeAttempt -> Handler (DNSLeafName, Text)
handleAAAARegister rt dnsleaf textval apex authorization hmac = do
    register rt (Credentials authorization hmac) AAAA apex dnsleaf $
        snd . ipRecord . IP.IPv6 . IP.fromHostAddress6 . IPv6.toWord32s <$> IPv6.decode textval
    pure (dnsleaf, textval)

ipRecord :: IP.IP -> (RecordType, DNS.RData)
ipRecord (IP.IPv4 ip) = (A, DNS.RD_A ip)
ipRecord (IP.IPv6 ip) = (AAAA, DNS.RD_AAAA ip)

{- | Authorizes a registration, then checks its leaf and its value ('Nothing'
when it is not an address), then stores it.
-}
register :: Runtime -> Credentials -> RecordType -> Maybe Text -> DNSLeafName -> Maybe DNS.RData -> Handler ()
register rt creds typ apex leaf value = do
    auth <- authorized rt creds =<< liftIO (authorizeSet (authenticator rt) (dnsApex rt) creds typ apex leaf)
    rejectInvalidLeaf rt leaf
    rdata <- maybe (failRegistration rt "error" IPParsingError err400) pure value
    case setRecord auth rdata of
        Nothing -> failRegistration rt "error" RecordTypeError err500
        Just (record, update) -> liftIO $ do
            atomicModifyIORef' (rrs rt) $ \xs -> (update xs, ())
            Prometheus.withLabel (cnt_registrations $ counters rt) "success" Prometheus.incCounter
            runTracer (tracer rt) $ RegistrationSuccess (authorizedBy auth) record

handleListRegistrations :: Runtime -> Maybe Text -> Maybe ChallengeAttempt -> Handler Registrations
handleListRegistrations rt authorization hmac = do
    let creds = Credentials authorization hmac
    auth <- authorized rt creds =<< liftIO (authorizeList (authenticator rt) creds)
    Registrations . map show . listRecords auth <$> liftIO (readRRs rt)

{- | Goes on with an authorization, or refuses the request. Refused tokens get
the errors of RFC 6750; the word in the body says what is wrong, never what
the token holds.
-}
authorized :: Runtime -> Credentials -> Either AuthError a -> Handler a
authorized rt creds result = do
    liftIO $ Prometheus.withLabel (cnt_auth $ counters rt) (Text.pack $ show method, outcome) Prometheus.incCounter
    case result of
        Right a -> pure a
        Left err -> failRegistration rt "auth-error" (AuthError method err) $ response err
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

failRegistration :: Runtime -> Text -> RegistrationFailedReason -> ServerError -> Handler a
failRegistration rt status reason err = do
    liftIO $ do
        Prometheus.withLabel (cnt_registrations $ counters rt) status Prometheus.incCounter
        runTracer (tracer rt) $ RegistrationFailed reason
    throwError err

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
    | otherwise = failRegistration rt "error" LeafNameError err400
