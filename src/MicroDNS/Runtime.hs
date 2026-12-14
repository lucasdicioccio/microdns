{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

module MicroDNS.Runtime where

import Control.Exception (IOException, bracketOnError, throwIO, try)
import Control.Monad (when)
import Data.Foldable (traverse_)
import Data.IORef (IORef, newIORef)
import Data.Streaming.Network.Internal (HostPreference (..))
import Data.Text (Text)
import qualified Network.DNS as DNS
import Network.Socket
import Prod.Tracer
import qualified Prometheus as Prometheus

import MicroDNS.DAI

data Trace
    = ParsingError DNS.DNSError
    | HandlingRequest Request
    | RequestHandled Request Response
    | Listening Transport SockAddr
    | BindSkipped Family IOException
    | ResponseTruncated Request
    | TcpConnectionRefused SockAddr
    | TcpConnectionClosed SockAddr Text
    | TcpAcceptFailed IOException
    deriving (Show)

data Counters
    = Counters
    { cnt_packets :: Prometheus.Vector Text Prometheus.Counter
    , cnt_messages :: Prometheus.Vector Text Prometheus.Counter
    , cnt_questions :: Prometheus.Vector (Text, Text) Prometheus.Counter
    , cnt_responses :: Prometheus.Counter
    , cnt_ignores :: Prometheus.Counter
    , cnt_rrs :: Prometheus.Counter
    , cnt_truncated :: Prometheus.Counter
    , cnt_tcp_connections :: Prometheus.Vector Text Prometheus.Counter
    , gauge_tcp_open :: Prometheus.Gauge
    }

initCounters :: IO Counters
initCounters =
    Counters
        <$> Prometheus.register
            ( Prometheus.vector
                "transport"
                (Prometheus.counter (Prometheus.Info "dns_packets" "number of DNS packets (UDP datagrams, TCP frames)"))
            )
        <*> Prometheus.register
            ( Prometheus.vector
                "transport"
                (Prometheus.counter (Prometheus.Info "dns_messages" "number of DNS messages"))
            )
        <*> Prometheus.register
            ( Prometheus.vector
                ("fqdn", "type")
                (Prometheus.counter (Prometheus.Info "dns_questions" "number of DNS questions"))
            )
        <*> Prometheus.register
            (Prometheus.counter (Prometheus.Info "dns_responses" "number of DNS responses"))
        <*> Prometheus.register
            (Prometheus.counter (Prometheus.Info "dns_ignores" "number of DNS requests ignored"))
        <*> Prometheus.register
            (Prometheus.counter (Prometheus.Info "dns_rrs" "number of DNS RRs"))
        <*> Prometheus.register
            (Prometheus.counter (Prometheus.Info "dns_truncated" "number of UDP responses truncated (TC bit set)"))
        <*> Prometheus.register
            ( Prometheus.vector
                "outcome"
                (Prometheus.counter (Prometheus.Info "dns_tcp_connections" "number of DNS-over-TCP connections, accepted or refused"))
            )
        <*> Prometheus.register
            (Prometheus.gauge (Prometheus.Info "dns_tcp_open_connections" "number of DNS-over-TCP connections open"))

-- | Limits on DNS-over-TCP connections.
data TcpSettings = TcpSettings
    { tcpIdleTimeout :: Int
    -- ^ microseconds a connection may wait for its next bytes before it is closed
    , tcpMaxConnections :: Int
    -- ^ connections open at once; more are closed as soon as accepted
    }
    deriving (Show)

defaultTcpSettings :: TcpSettings
defaultTcpSettings = TcpSettings 10_000_000 64

data Runtime = Runtime
    { dnsUdpSockets :: [Socket]
    , dnsTcpSockets :: [Socket]
    , tcpSettings :: TcpSettings
    , tcpOpenConnections :: IORef Int
    , tracer :: Tracer IO Trace
    , counters :: Counters
    }

{- | Binds a UDP and a TCP socket on the port for each address the host
preference names: @*@ binds every IPv4 and every IPv6 address (IPv6 is
skipped, with a trace, where the host has none), @*4@ and @!4@ every IPv4
address, @*6@ and @!6@ every IPv6 address, a literal its first address.
-}
initRuntime :: HostPreference -> Int -> TcpSettings -> Tracer IO Trace -> IO Runtime
initRuntime host portnum settings tracer = do
    (udps, tcps) <- unzip . concat <$> traverse bindBoth (addressesFor host)
    Runtime udps tcps settings
        <$> newIORef 0
        <*> pure tracer
        <*> initCounters
  where
    bindBoth :: (Maybe String, Family, Bool) -> IO [(Socket, Socket)]
    bindBoth (name, family, optional) = do
        result <- try $ do
            addr <- resolve name family
            bracketOnError (bindSocket addr Datagram) close $ \udp -> do
                tcp <- bindSocket addr Stream
                listen tcp 128
                pure (udp, tcp)
        case result of
            Right (udp, tcp) -> do
                traverse_ (\(t, s) -> runTracer tracer . Listening t =<< getSocketName s) [(UDP, udp), (TCP, tcp)]
                pure [(udp, tcp)]
            Left err
                | optional -> runTracer tracer (BindSkipped family err) >> pure []
                | otherwise -> throwIO err

    resolve :: Maybe String -> Family -> IO AddrInfo
    resolve name family = do
        let hints = defaultHints{addrFlags = [AI_PASSIVE, AI_NUMERICSERV], addrFamily = family, addrSocketType = Datagram}
        addrs <- getAddrInfo (Just hints) name (Just $ show portnum)
        case addrs of
            (addr : _) -> pure addr
            [] -> ioError $ userError $ "no address to bind DNS to for " <> show host

    bindSocket :: AddrInfo -> SocketType -> IO Socket
    bindSocket addr typ =
        bracketOnError (socket (addrFamily addr) typ defaultProtocol) close $ \skt -> do
            setSocketOption skt ReuseAddr 1
            when (addrFamily addr == AF_INET6) $ setSocketOption skt IPv6Only 1
            bind skt (addrAddress addr)
            pure skt

-- | Names, families and whether failing to bind is fine, per host preference.
addressesFor :: HostPreference -> [(Maybe String, Family, Bool)]
addressesFor HostAny = [(Nothing, AF_INET, False), (Nothing, AF_INET6, True)]
addressesFor HostIPv4 = [(Nothing, AF_INET, False)]
addressesFor HostIPv4Only = [(Nothing, AF_INET, False)]
addressesFor HostIPv6 = [(Nothing, AF_INET6, False)]
addressesFor HostIPv6Only = [(Nothing, AF_INET6, False)]
addressesFor (Host name) = [(Just name, AF_UNSPEC, False)]
