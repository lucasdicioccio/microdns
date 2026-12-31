{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE TypeOperators #-}

module Main where

import Control.Concurrent.Async
import Data.Coerce (coerce)
import Data.Maybe (catMaybes, fromMaybe, isJust)
import Data.String (fromString)
import qualified Network.DNS as DNS

import Options.Generic

import Data.ByteString (ByteString)
import qualified Data.ByteString as ByteString
import qualified Data.Text as Text
import qualified Data.Text.IO as Text
import qualified Network.Wai.Handler.Warp as Warp
import qualified Network.Wai.Handler.WarpTLS as Warp
import qualified Network.Wai.Middleware.RequestLogger as RequestLogger
import qualified Paths_prodapi_core
import qualified Paths_prodapi_web
import qualified Prod.App as Prod
import Prod.Status
import Prod.Tracer (tracePrint)
import System.Exit (die)
import qualified Text.Megaparsec as Megaparsec

import qualified MicroDNS
import qualified MicroDNS.DynamicRegistration as DynamicRegistration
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
        , webHmacSecretFile :: FilePath <?> "shared secret file for hmac"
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
        , webHmacSecretFile :: FilePath <?> "shared secret file for hmac"
        , webPort :: Int <?> "web console port number"
        , webBindAddress :: Maybe Text <?> "address the web API binds to (default: *4, every IPv4 address)"
        , certFile :: FilePath <?> "certificate file"
        , keyFile :: FilePath <?> "key file"
        , zoneFile :: FilePath <?> "zonefile"
        }
    deriving (Generic, Show)
instance ParseRecord Params

main :: IO ()
main = do
    args <- getRecord "microdns"
    tcp <- either die pure $ tcpSettings args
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
    let dynamicRecords = MicroDNS.withRecords $ DynamicRegistration.readRRs (dynamicRegistrationRuntime appRuntime)
    let zoneFileRecords = MicroDNS.withRecords $ pure configRRs
    let dnsapp =
            MicroDNS.traceRequests (MicroDNS.tracer dnsrt)
                . MicroDNS.countRequests (MicroDNS.counters dnsrt)
                . MicroDNS.catchExceptions (MicroDNS.reportException dnsrt)
                . dynamicRecords
                . zoneFileRecords
                $ MicroDNS.answerFromRecords apexes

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
    runWebApp params@Plain{} webapp =
        Warp.runSettings (webSettings params) webapp
    runWebApp params@Tls{} webapp =
        let tlsSettings = Warp.tlsSettings (coerce $ certFile params) (coerce $ keyFile params)
         in Warp.runTLS tlsSettings (webSettings params) webapp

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

initRuntime :: Params -> IO Runtime
initRuntime params = do
    secret <- ByteString.readFile (coerce $ webHmacSecretFile params)
    Runtime
        <$> DynamicRegistration.initRuntime tracePrint secret (MicroDNS.apexFromText $ coerce $ dnsApex params)

serveApi :: Runtime -> Server Api
serveApi Runtime{..} = DynamicRegistration.handleDynamicRegistration dynamicRegistrationRuntime
