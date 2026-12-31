{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

module MicroDNS.Runtime where

import Control.Exception (SomeAsyncException, SomeException, bracketOnError, fromException, throwIO, try, tryJust)
import Control.Monad (when)
import Data.Foldable (traverse_)
import Data.IORef (IORef, newIORef)
import Data.Maybe (fromMaybe, isJust)
import Data.Streaming.Network.Internal (HostPreference (..))
import Data.Text (Text)
import GHC.IO.Exception (IOException (..))
import qualified Network.DNS as DNS
import Network.Socket
import Prod.Tracer
import qualified Prometheus as Prometheus
import System.IO.Error (modifyIOError)

import MicroDNS.DAI

data Trace
    = ParsingError DNS.DNSError
    | HandlingRequest Request
    | RequestHandled Request Response
    | Listening Transport SockAddr
    | BindSkipped Family IOException
    | ResponseTruncated Request
    | HandlerFailed Request SomeException
    | ResponseNotSent Request IOException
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
    , cnt_ignores :: Prometheus.Vector Text Prometheus.Counter
    , cnt_exceptions :: Prometheus.Counter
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
            ( Prometheus.vector
                "reason"
                (Prometheus.counter (Prometheus.Info "dns_ignores" "number of DNS requests ignored"))
            )
        <*> Prometheus.register
            (Prometheus.counter (Prometheus.Info "dns_handler_exceptions" "number of DNS requests whose handler threw an exception"))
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
    -- ^ unused when there is no TCP socket
    , tcpOpenConnections :: IORef Int
    , tracer :: Tracer IO Trace
    , counters :: Counters
    }

-- | Traces and counts an exception thrown by a handler.
reportException :: Runtime -> Request -> SomeException -> IO ()
reportException rt req err = do
    Prometheus.incCounter $ cnt_exceptions $ counters rt
    runTracer (tracer rt) $ HandlerFailed req err

{- | Like 'try' for any exception but the asynchronous ones, which go through:
they are meant for the thread, not for the action it runs.
-}
trySync :: IO a -> IO (Either SomeException a)
trySync = tryJust $ \err ->
    case fromException err :: Maybe SomeAsyncException of
        Just _ -> Nothing
        Nothing -> Just err

{- | Binds a UDP socket on the port, and a TCP socket when given TCP settings,
for each address the host preference names: @*@ binds every IPv4 and every
IPv6 address (IPv6 is skipped, with a trace, where the host has none), @*4@
and @!4@ every IPv4 address, @*6@ and @!6@ every IPv6 address, a literal its
first address. Without TCP settings no TCP socket is opened at all.
-}
initRuntime :: HostPreference -> Int -> Maybe TcpSettings -> Tracer IO Trace -> IO Runtime
initRuntime host portnum tcp tracer = do
    (udps, tcps) <- unzip . concat <$> traverse bindAddress (addressesFor host)
    Runtime udps (concat tcps) (fromMaybe defaultTcpSettings tcp)
        <$> newIORef 0
        <*> pure tracer
        <*> initCounters
  where
    bindAddress :: (Maybe String, Family, Bool) -> IO [(Socket, [Socket])]
    bindAddress (name, family, optional) = do
        result <- try $ do
            addr <- resolve name family
            bracketOnError (bindSocket addr UDP) close $ \udp -> do
                tcps <- if isJust tcp then pure <$> listenTcp addr else pure []
                pure (udp, tcps)
        case result of
            Right (udp, tcps) -> do
                traverse_ (\(t, s) -> runTracer tracer . Listening t =<< getSocketName s) $ (UDP, udp) : map ((,) TCP) tcps
                pure [(udp, tcps)]
            Left err
                | optional -> runTracer tracer (BindSkipped family err) >> pure []
                | otherwise -> throwIO err

    listenTcp :: AddrInfo -> IO Socket
    listenTcp addr =
        bracketOnError (bindSocket addr TCP) close $ \skt -> do
            naming TCP addr $ listen skt 128
            pure skt

    resolve :: Maybe String -> Family -> IO AddrInfo
    resolve name family = do
        let hints = defaultHints{addrFlags = [AI_PASSIVE, AI_NUMERICSERV], addrFamily = family, addrSocketType = Datagram}
        addrs <- getAddrInfo (Just hints) name (Just $ show portnum)
        case addrs of
            (addr : _) -> pure addr
            [] -> ioError $ userError $ "no address to bind DNS to for " <> show host

    bindSocket :: AddrInfo -> Transport -> IO Socket
    bindSocket addr transport =
        bracketOnError (socket (addrFamily addr) (socketTypeOf transport) defaultProtocol) close $ \skt -> do
            setSocketOption skt ReuseAddr 1
            when (addrFamily addr == AF_INET6) $ setSocketOption skt IPv6Only 1
            naming transport addr $ bind skt (addrAddress addr)
            pure skt

    socketTypeOf :: Transport -> SocketType
    socketTypeOf UDP = Datagram
    socketTypeOf TCP = Stream

    -- a failure says which address, port and protocol, and what to do
    naming :: Transport -> AddrInfo -> IO a -> IO a
    naming transport addr = modifyIOError $ \err ->
        err
            { ioe_location = "cannot serve DNS over " <> show transport <> " on " <> show (addrAddress addr)
            , ioe_description = ioe_description err <> "; --dnsBindAddress picks another address"
            }

-- | Names, families and whether failing to bind is fine, per host preference.
addressesFor :: HostPreference -> [(Maybe String, Family, Bool)]
addressesFor HostAny = [(Nothing, AF_INET, False), (Nothing, AF_INET6, True)]
addressesFor HostIPv4 = [(Nothing, AF_INET, False)]
addressesFor HostIPv4Only = [(Nothing, AF_INET, False)]
addressesFor HostIPv6 = [(Nothing, AF_INET6, False)]
addressesFor HostIPv6Only = [(Nothing, AF_INET6, False)]
addressesFor (Host name) = [(Just name, AF_UNSPEC, False)]
