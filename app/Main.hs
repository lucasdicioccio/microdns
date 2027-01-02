{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE TypeOperators #-}

module Main where

import Control.Concurrent.Async
import Control.Exception (bracket)
import Control.Monad (when)
import Data.Coerce (coerce)
import Data.Maybe (fromMaybe, isJust, isNothing)
import Data.String (fromString)
import qualified Network.DNS as DNS

import Options.Generic

import qualified Data.Aeson as Aeson
import qualified Data.ByteString as ByteString
import qualified Data.ByteString.Base16 as Base16
import qualified Data.ByteString.Lazy as LByteString
import qualified Data.Text as Text
import qualified Data.Text.Encoding as Text
import qualified Data.Text.IO as Text
import Data.Time.Clock.POSIX (getPOSIXTime)
import qualified Network.Wai.Handler.Warp as Warp
import qualified Network.Wai.Handler.WarpTLS as Warp
import qualified Network.Wai.Middleware.RequestLogger as RequestLogger
import qualified Paths_prodapi_core
import qualified Paths_prodapi_web
import qualified Prod.App as Prod
import Prod.Status
import Prod.Tracer (tracePrint)
import System.Entropy (getEntropy)
import System.Exit (die)
import System.IO (hClose, hPutStrLn, stderr)
import qualified System.Posix.IO as Posix
import qualified Text.Megaparsec as Megaparsec

import qualified MicroDNS
import MicroDNS.Authorization (newAuthenticator)
import qualified MicroDNS.Challenge as Challenge
import qualified MicroDNS.DynamicRegistration as DynamicRegistration
import qualified MicroDNS.RecordStore as RecordStore
import qualified MicroDNS.Token as Token
import Servant

type DNSApex = Text

data Params
    = Plain
        { dnsPort :: Int <?> "DNS port number"
        , dnsApex :: Text <?> "delegated DNS apex"
        , dnsBindAddress :: Maybe Text <?> "address the DNS sockets bind to (default: *, every IPv4 and IPv6 address)"
        , dnsTcp :: Bool <?> "also serve DNS over TCP (default: UDP only)"
        , dnsTcpIdleTimeout :: Maybe Int <?> "seconds a DNS-over-TCP connection may stay idle (default: 10; needs --dnsTcp)"
        , dnsTcpMaxConnections :: Maybe Int <?> "DNS-over-TCP connections open at once (default: 64; needs --dnsTcp)"
        , dnsRateLimit :: Maybe Int <?> "UDP queries per second answered for each source prefix, the others are dropped (default: no limit)"
        , dnsRateLimitBurst :: Maybe Int <?> "queries a source prefix may send at once (default: 5 times --dnsRateLimit, which it needs)"
        , dnsRateLimitIPv4Prefix :: Maybe Int <?> "bits of an IPv4 source prefix (default: 24; needs --dnsRateLimit)"
        , dnsRateLimitIPv6Prefix :: Maybe Int <?> "bits of an IPv6 source prefix (default: 56; needs --dnsRateLimit)"
        , dnsRateLimitMaxPrefixes :: Maybe Int <?> "source prefixes remembered at once (default: 10000; needs --dnsRateLimit)"
        , webTokenKeysFile :: Maybe FilePath <?> "public keys (JWK set) that verify the tokens of the web API; needs --webTokenAudience"
        , webTokenAudience :: Maybe Text <?> "audience (aud) that tokens must name; needs --webTokenKeysFile"
        , webHmacSecretFile :: Maybe FilePath <?> "deprecated, use tokens: shared secret file for hmac"
        , maxDynamicRecords :: Maybe Int <?> "dynamic records kept at once, further ones are refused (default: 10000)"
        , debugListRegistrations :: Bool <?> "for debugging: serve GET /registrations, to authorized requests (default: 404)"
        , challengeApex :: Maybe Text <?> "zone where other domains delegate their ACME DNS-01 challenges (default: none); needs --challengeSigningKeyFile"
        , challengeSigningKeyFile :: Maybe FilePath <?> "private key (JWK) that signs the tokens of the tenants of --challengeApex, used for nothing else"
        , challengeTokenDays :: Maybe Int <?> "days until the token of a new tenant expires (default: 3650; needs --challengeApex)"
        , webPort :: Int <?> "web console port number"
        , webBindAddress :: Maybe Text <?> "address the web API binds to (default: *4, every IPv4 address)"
        , zoneFile :: FilePath <?> "zonefile"
        }
    | Tls
        { dnsPort :: Int <?> "DNS port number"
        , dnsApex :: Text <?> "delegated DNS apex"
        , dnsBindAddress :: Maybe Text <?> "address the DNS sockets bind to (default: *, every IPv4 and IPv6 address)"
        , dnsTcp :: Bool <?> "also serve DNS over TCP (default: UDP only)"
        , dnsTcpIdleTimeout :: Maybe Int <?> "seconds a DNS-over-TCP connection may stay idle (default: 10; needs --dnsTcp)"
        , dnsTcpMaxConnections :: Maybe Int <?> "DNS-over-TCP connections open at once (default: 64; needs --dnsTcp)"
        , dnsRateLimit :: Maybe Int <?> "UDP queries per second answered for each source prefix, the others are dropped (default: no limit)"
        , dnsRateLimitBurst :: Maybe Int <?> "queries a source prefix may send at once (default: 5 times --dnsRateLimit, which it needs)"
        , dnsRateLimitIPv4Prefix :: Maybe Int <?> "bits of an IPv4 source prefix (default: 24; needs --dnsRateLimit)"
        , dnsRateLimitIPv6Prefix :: Maybe Int <?> "bits of an IPv6 source prefix (default: 56; needs --dnsRateLimit)"
        , dnsRateLimitMaxPrefixes :: Maybe Int <?> "source prefixes remembered at once (default: 10000; needs --dnsRateLimit)"
        , webTokenKeysFile :: Maybe FilePath <?> "public keys (JWK set) that verify the tokens of the web API; needs --webTokenAudience"
        , webTokenAudience :: Maybe Text <?> "audience (aud) that tokens must name; needs --webTokenKeysFile"
        , webHmacSecretFile :: Maybe FilePath <?> "deprecated, use tokens: shared secret file for hmac"
        , maxDynamicRecords :: Maybe Int <?> "dynamic records kept at once, further ones are refused (default: 10000)"
        , debugListRegistrations :: Bool <?> "for debugging: serve GET /registrations, to authorized requests (default: 404)"
        , challengeApex :: Maybe Text <?> "zone where other domains delegate their ACME DNS-01 challenges (default: none); needs --challengeSigningKeyFile"
        , challengeSigningKeyFile :: Maybe FilePath <?> "private key (JWK) that signs the tokens of the tenants of --challengeApex, used for nothing else"
        , challengeTokenDays :: Maybe Int <?> "days until the token of a new tenant expires (default: 3650; needs --challengeApex)"
        , webPort :: Int <?> "web console port number"
        , webBindAddress :: Maybe Text <?> "address the web API binds to (default: *4, every IPv4 address)"
        , certFile :: FilePath <?> "certificate file"
        , keyFile :: FilePath <?> "key file"
        , zoneFile :: FilePath <?> "zonefile"
        }
    | Keygen
        { privateKeyFile :: FilePath <?> "private key file (JWK), which signs tokens"
        , publicKeysFile :: FilePath <?> "public keys file (JWK set) to write, for --webTokenKeysFile"
        }
    | Token
        { privateKeyFile :: FilePath <?> "private key file (JWK), which signs tokens"
        , audience :: Text <?> "the --webTokenAudience of the server"
        , grant :: [Text] <?> "what the token may do, as JSON (repeatable)"
        , validForSeconds :: Maybe Int <?> "seconds until the token expires (default: 3600)"
        , singleUse :: Bool <?> "the token is accepted only once"
        }
    deriving (Generic, Show)
instance ParseRecord Params

main :: IO ()
main = do
    args <- getRecord "microdns"
    case args of
        Keygen{} -> keygen (unHelpful $ privateKeyFile args) (unHelpful $ publicKeysFile args)
        Token{} -> mint args
        _ -> runServer args

-- | Writes a new key pair, in files that must not exist yet.
keygen :: FilePath -> FilePath -> IO ()
keygen private public = do
    key <- Token.generateSigningKey
    keys <- maybe (die "microdns: no public key") pure $ Token.publicKeySet key
    writeNew 0o600 private $ Aeson.encode key
    writeNew 0o644 public $ Aeson.encode keys
  where
    writeNew mode path content = do
        fd <- Posix.openFd path Posix.WriteOnly Posix.defaultFileFlags{Posix.exclusive = True, Posix.creat = Just mode}
        bracket (Posix.fdToHandle fd) hClose $ \h -> LByteString.hPutStr h $ content <> "\n"

-- | Prints a token.
mint :: Params -> IO ()
mint params = do
    key <- either (die . (("microdns: " <> path <> ": ") <>)) pure . Token.parseSigningKey =<< LByteString.readFile path
    grants <- traverse parseGrant $ unHelpful $ grant params
    when (null grants) $ die "microdns: a token needs at least one --grant"
    when (validity <= 0) $ die "microdns: --validForSeconds must be positive"
    now <- getPOSIXTime
    tokenId <- if unHelpful (singleUse params) then Just <$> randomId else pure Nothing
    -- a little in the past, for a server whose clock is late
    token <- Token.mintToken key $ Token.Claims [unHelpful $ audience params] (now - 30) (now + fromIntegral validity) tokenId grants
    either (die . ("microdns: " <>)) (ByteString.putStr . (<> "\n")) token
  where
    path = unHelpful $ privateKeyFile params
    validity = fromMaybe 3600 $ unHelpful $ validForSeconds params

    parseGrant txt =
        either (\err -> die $ "microdns: --grant " <> Text.unpack txt <> ": " <> err) pure $
            Aeson.eitherDecodeStrict $
                Text.encodeUtf8 txt

    randomId = Text.decodeUtf8 . Base16.encode <$> getEntropy 16

runServer :: Params -> IO ()
runServer args = do
    tcp <- either die pure $ tcpSettings args
    limitRate <- maybe (pure id) (fmap MicroDNS.limitRate . MicroDNS.newRateLimiter) =<< either die pure (rateLimitSettings args)
    -- app glueing
    healthRt <- (Prod.alwaysReadyRuntime tracePrint)
    init <- Prod.initialize healthRt
    appRuntime <- initRuntime args
    let webapp =
            RequestLogger.logStdoutDev $
                Prod.app
                    init
                    apiStatus
                    (statusPage <> versionsSection [("prodapi-core", Paths_prodapi_core.version), ("prodapi-web", Paths_prodapi_web.version)])
                    (serveApi appRuntime)
                    (Proxy @Api)
    dnsrt <- MicroDNS.initRuntime (bindHost "*" $ dnsBindAddress args) (coerce $ dnsPort args) tcp tracePrint
    (apexes, configRRs) <- loadConfigRRs (MicroDNS.apexFromText $ coerce $ dnsApex args) (coerce zoneFile args)
    _ <- traverse print configRRs
    challenges <- traverse (challengeHandler apexes configRRs) $ challengeZone appRuntime
    let dynamicRecords = MicroDNS.withRecords $ DynamicRegistration.readRRs (dynamicRegistrationRuntime appRuntime)
    let zoneFileRecords = MicroDNS.withRecords $ pure configRRs
    -- the queries over the limit are counted but not traced: a flood would
    -- fill the logs
    let dnsapp =
            MicroDNS.countRequestsNamed (maybe id (hideTenant . Challenge.zoneApex) $ challengeZone appRuntime) (MicroDNS.counters dnsrt)
                . limitRate
                . MicroDNS.traceRequests (MicroDNS.tracer dnsrt)
                . MicroDNS.catchExceptions (MicroDNS.reportException dnsrt)
                $ MicroDNS.tryInOrder
                    [ fromMaybe MicroDNS.declining challenges
                    , dynamicRecords . zoneFileRecords $ MicroDNS.answerFromRecords apexes
                    ]

    let dns = MicroDNS.serve dnsrt dnsapp
    let web = runWebApp args webapp

    _ <-
        runConcurrently $
            (,,)
                <$> Concurrently web
                <*> Concurrently dns
    pure ()
  where
    runWebApp :: Params -> Application -> IO ()
    runWebApp params@Tls{} webapp =
        let tlsSettings = Warp.tlsSettings (coerce $ certFile params) (coerce $ keyFile params)
         in Warp.runTLS tlsSettings (webSettings params) webapp
    runWebApp params webapp =
        Warp.runSettings (webSettings params) webapp

    webSettings :: Params -> Warp.Settings
    webSettings params =
        Warp.setHost (bindHost "*4" $ webBindAddress params) $
            Warp.setPort (coerce $ webPort params) $
                Warp.defaultSettings

    -- An address flag as a warp/streaming-commons HostPreference: a literal
    -- address (127.0.0.1, ::1) or a wildcard (*4, *6, *). Absent means the
    -- given default: *4 (every IPv4 address) for the web API, as microdns
    -- always did, and * (every IPv4 and IPv6 address) for DNS.
    bindHost :: Text -> Maybe Text <?> help -> Warp.HostPreference
    bindHost def = fromString . Text.unpack . fromMaybe def . unHelpful

    -- Nothing without --dnsTcp: no TCP socket. The limits alone are refused
    -- rather than ignored: whoever sets them expects TCP to be served.
    tcpSettings :: Params -> Either String (Maybe MicroDNS.TcpSettings)
    tcpSettings params
        | unHelpful (dnsTcp params) =
            Right $
                Just
                    MicroDNS.TcpSettings
                        { MicroDNS.tcpIdleTimeout = maybe (MicroDNS.tcpIdleTimeout MicroDNS.defaultTcpSettings) (* 1000000) idleTimeout
                        , MicroDNS.tcpMaxConnections = fromMaybe (MicroDNS.tcpMaxConnections MicroDNS.defaultTcpSettings) maxConnections
                        }
        | isJust idleTimeout || isJust maxConnections =
            Left "microdns: --dnsTcpIdleTimeout and --dnsTcpMaxConnections need --dnsTcp, DNS over TCP is off without it"
        | otherwise = Right Nothing
      where
        idleTimeout = unHelpful $ dnsTcpIdleTimeout params
        maxConnections = unHelpful $ dnsTcpMaxConnections params

    -- Nothing without --dnsRateLimit; the other settings alone are refused.
    rateLimitSettings :: Params -> Either String (Maybe MicroDNS.RateLimitSettings)
    rateLimitSettings params =
        case unHelpful $ dnsRateLimit params of
            Just perSecond -> do
                let defaults = MicroDNS.defaultRateLimitSettings perSecond
                    settings =
                        defaults
                            { MicroDNS.rateLimitBurst = fromMaybe (MicroDNS.rateLimitBurst defaults) burst
                            , MicroDNS.rateLimitIPv4Prefix = fromMaybe (MicroDNS.rateLimitIPv4Prefix defaults) ipv4Prefix
                            , MicroDNS.rateLimitIPv6Prefix = fromMaybe (MicroDNS.rateLimitIPv6Prefix defaults) ipv6Prefix
                            , MicroDNS.rateLimitMaxPrefixes = fromMaybe (MicroDNS.rateLimitMaxPrefixes defaults) maxPrefixes
                            }
                either (Left . ("microdns: --dnsRateLimit settings: " <>)) (const $ Right $ Just settings) $
                    MicroDNS.checkRateLimitSettings settings
            Nothing
                | any isJust [burst, ipv4Prefix, ipv6Prefix, maxPrefixes] ->
                    Left "microdns: the --dnsRateLimit* settings need --dnsRateLimit, queries are not limited without it"
                | otherwise -> Right Nothing
      where
        burst = unHelpful $ dnsRateLimitBurst params
        ipv4Prefix = unHelpful $ dnsRateLimitIPv4Prefix params
        ipv6Prefix = unHelpful $ dnsRateLimitIPv6Prefix params
        maxPrefixes = unHelpful $ dnsRateLimitMaxPrefixes params

    -- A zone below the challenge zone would be hidden by it.
    challengeHandler :: [MicroDNS.Apex] -> [DNS.ResourceRecord] -> Challenge.ChallengeZone -> IO MicroDNS.Handler
    challengeHandler apexes records zone = do
        let apex = Challenge.zoneApex zone
            name = MicroDNS.apexName apex
            below = [n | n <- map MicroDNS.apexName apexes, n /= name, MicroDNS.inZone name n]
        when (not $ null below) $
            die $ "microdns: --challengeApex " <> Text.unpack name <> " has another zone below it: " <> Text.unpack (Text.unwords below)
        pure $ Challenge.challengeHandler zone $ Challenge.zoneRecords apex apexes records

    -- One label in the metrics for all the names of the challenge zone: there
    -- is one per tenant, and anybody can ask for made-up ones.
    hideTenant :: MicroDNS.Apex -> Text -> Text
    hideTenant apex fqdn
        | MicroDNS.inZone (MicroDNS.apexName apex) (Text.toLower fqdn) = "*." <> MicroDNS.apexName apex
        | otherwise = fqdn

    apiStatus :: IO Text
    apiStatus = pure "ok"

    loadConfigRRs :: MicroDNS.Apex -> FilePath -> IO ([MicroDNS.Apex], [DNS.ResourceRecord])
    loadConfigRRs apex zfile = do
        zonecontent <- Megaparsec.parse MicroDNS.zoneFile zfile <$> Text.readFile zfile
        case zonecontent of
            Left err -> error $ show err
            Right zones -> pure (MicroDNS.collectApexes apex zones, MicroDNS.collectDirectives apex zones)

type Api = DynamicRegistration.Api

data Runtime = Runtime
    { dynamicRegistrationRuntime :: DynamicRegistration.Runtime
    }

challengeZone :: Runtime -> Maybe Challenge.ChallengeZone
challengeZone = DynamicRegistration.challengeZone . dynamicRegistrationRuntime

initRuntime :: Params -> IO Runtime
initRuntime params = do
    let maxRecords = fromMaybe (RecordStore.maxRecords RecordStore.defaultLimits) $ unHelpful $ maxDynamicRecords params
    when (maxRecords <= 0) $ die "microdns: --maxDynamicRecords must be positive"
    verifier <- case (unHelpful $ webTokenKeysFile params, unHelpful $ webTokenAudience params) of
        (Nothing, Nothing) -> pure Nothing
        (Just path, Just aud) | not (Text.null aud) -> do
            keys <- either (die . (("microdns: --webTokenKeysFile " <> path <> ": ") <>)) pure . Token.parseVerificationKeys =<< LByteString.readFile path
            pure $ Just $ Token.Verifier keys aud
        _ -> die "microdns: --webTokenKeysFile and --webTokenAudience go together, tokens are refused without either"
    secret <- traverse readSecret $ unHelpful $ webHmacSecretFile params
    when (isJust secret) $
        hPutStrLn stderr "microdns: --webHmacSecretFile is deprecated and will be removed, move to tokens (--webTokenKeysFile)"
    when (isNothing verifier && isNothing secret) $
        hPutStrLn stderr "microdns: neither --webTokenKeysFile nor --webHmacSecretFile is given, every registration is refused"
    auth <- newAuthenticator verifier secret
    challenges <- initChallenges verifier
    let listing
            | unHelpful (debugListRegistrations params) = DynamicRegistration.ListingOn
            | otherwise = DynamicRegistration.ListingOff
    Runtime
        <$> DynamicRegistration.initRuntime tracePrint auth listing RecordStore.defaultLimits{RecordStore.maxRecords = maxRecords} challenges (MicroDNS.apexFromText $ coerce $ dnsApex params)
  where
    -- Nothing without --challengeApex; the other settings alone are refused.
    initChallenges verifier =
        case (unHelpful $ challengeApex params, unHelpful $ challengeSigningKeyFile params, verifier) of
            (Nothing, Nothing, _) | isNothing (unHelpful $ challengeTokenDays params) -> pure Nothing
            (Just apex, Just path, Just webVerifier) -> do
                let days = fromMaybe 3650 $ unHelpful $ challengeTokenDays params
                when (days < 1 || days > 36500) $ die "microdns: --challengeTokenDays must be from 1 to 36500"
                key <- either (die . (("microdns: --challengeSigningKeyFile " <> path <> ": ") <>)) pure . Token.parseSigningKey =<< LByteString.readFile path
                zone <- Challenge.newChallengeZone webVerifier key (fromIntegral days * 86400) apex
                either (die . ("microdns: --challengeApex: " <>)) (pure . Just) zone
            (Just _, Just _, Nothing) ->
                die "microdns: --challengeApex needs --webTokenKeysFile, for the tokens that enrol tenants"
            _ -> die "microdns: --challengeApex and --challengeSigningKeyFile go together, and --challengeTokenDays needs them"

    readSecret path = do
        secret <- ByteString.readFile path
        when (ByteString.null secret) $ die $ "microdns: --webHmacSecretFile " <> path <> " is empty"
        pure secret

serveApi :: Runtime -> Server Api
serveApi Runtime{..} = DynamicRegistration.handleDynamicRegistration dynamicRegistrationRuntime
