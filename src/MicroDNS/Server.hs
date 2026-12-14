{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

module MicroDNS.Server (
    serve,
    serveUDP,
    serveTCP,
) where

import Control.Concurrent (forkFinally, threadDelay)
import Control.Concurrent.Async (mapConcurrently_)
import Control.Concurrent.MVar (newMVar, withMVar)
import Control.Exception (SomeException, try)
import Control.Monad (forever, join, void, when)
import Data.ByteString (ByteString)
import qualified Data.ByteString as ByteString
import Data.IORef (atomicModifyIORef')
import Data.Text (Text)
import qualified Data.Text as Text
import qualified Network.DNS as DNS
import Network.Socket (SockAddr, Socket, accept, close, gracefulClose)
import Network.Socket.ByteString (recv, recvFrom, sendAll, sendTo)
import Prod.Tracer (runTracer)
import qualified Prometheus as Prometheus
import System.Timeout (timeout)

import MicroDNS.DAI
import MicroDNS.Runtime
import MicroDNS.Transport

-- | Serves the handler on every UDP and TCP socket of the runtime.
serve :: Runtime -> Handler -> IO ()
serve rt handler =
    mapConcurrently_ id $
        map (serveUDP rt handler) (dnsUdpSockets rt)
            <> map (serveTCP rt handler) (dnsTcpSockets rt)

{- | Serves one UDP socket, one datagram at a time. A response that does not
fit the size the query allows is truncated, with the TC bit set.
-}
serveUDP :: Runtime -> Handler -> Socket -> IO ()
serveUDP rt handler skt =
    forever $ do
        (bs, addr) <- recvFrom skt (fromIntegral DNS.maxUdpSize)
        Prometheus.withLabel (cnt_packets $ counters rt) (transportLabel UDP) Prometheus.incCounter
        handlePacket rt handler UDP addr bs reply
  where
    reply :: Request -> DNS.DNSMessage -> IO ()
    reply req resp = do
        let (truncated, bs) = fitResponse (udpPayloadLimit $ requestMessage req) resp
        when truncated $ do
            Prometheus.incCounter $ cnt_truncated $ counters rt
            runTracer (tracer rt) $ ResponseTruncated req
        void $ sendTo skt bs (requestAddr req)

{- | Accepts DNS-over-TCP connections on a listening socket, each served in
its own thread: messages framed by a two-byte length, answered in order,
until the client closes or stays idle longer than the idle timeout. Above
the connection cap, a new connection is closed as soon as accepted.
-}
serveTCP :: Runtime -> Handler -> Socket -> IO ()
serveTCP rt handler listening =
    forever $ do
        accepted <- try $ accept listening
        case accepted of
            Left err -> do
                runTracer (tracer rt) $ TcpAcceptFailed err
                threadDelay 100_000
            Right (conn, addr) -> do
                admitted <- atomicModifyIORef' (tcpOpenConnections rt) admit
                if admitted
                    then do
                        connectionOutcome "accepted"
                        Prometheus.incGauge $ gauge_tcp_open $ counters rt
                        void $ forkFinally (serveConnection conn addr) (closeConnection conn addr)
                    else do
                        connectionOutcome "refused"
                        runTracer (tracer rt) $ TcpConnectionRefused addr
                        close conn
  where
    settings :: TcpSettings
    settings = tcpSettings rt

    admit :: Int -> (Int, Bool)
    admit n
        | n < tcpMaxConnections settings = (n + 1, True)
        | otherwise = (n, False)

    connectionOutcome :: Text -> IO ()
    connectionOutcome outcome =
        Prometheus.withLabel (cnt_tcp_connections $ counters rt) outcome Prometheus.incCounter

    closeConnection :: Socket -> SockAddr -> Either SomeException Text -> IO ()
    closeConnection conn addr result = do
        atomicModifyIORef' (tcpOpenConnections rt) (\n -> (n - 1, ()))
        Prometheus.decGauge $ gauge_tcp_open $ counters rt
        runTracer (tracer rt) $ TcpConnectionClosed addr $ either (Text.pack . show) id result
        void (try (gracefulClose conn 1000) :: IO (Either SomeException ()))

    -- answers the connection's messages in order; returns why it ended
    serveConnection :: Socket -> SockAddr -> IO Text
    serveConnection conn addr = do
        sendLock <- newMVar ()
        let reply :: Request -> DNS.DNSMessage -> IO ()
            reply _ resp = do
                let (_, bs) = fitResponse tcpPayloadLimit resp
                withMVar sendLock $ \_ -> sendAll conn (frame bs)
            loop :: IO Text
            loop = do
                prefix <- readIdle 2
                case frameLength =<< prefix of
                    Nothing -> pure "closed or idle"
                    Just 0 -> pure "empty frame"
                    Just n -> do
                        body <- readIdle n
                        case body of
                            Nothing -> pure "closed or idle within a frame"
                            Just bs -> do
                                Prometheus.withLabel (cnt_packets $ counters rt) (transportLabel TCP) Prometheus.incCounter
                                handlePacket rt handler TCP addr bs reply
                                loop
        loop
      where
        readIdle :: Int -> IO (Maybe ByteString)
        readIdle n = join <$> timeout (tcpIdleTimeout settings) (recvExactly conn n)

-- | Reads exactly n bytes; 'Nothing' if the peer closes first.
recvExactly :: Socket -> Int -> IO (Maybe ByteString)
recvExactly conn = go []
  where
    go :: [ByteString] -> Int -> IO (Maybe ByteString)
    go acc 0 = pure $ Just $ ByteString.concat $ reverse acc
    go acc n = do
        bs <- recv conn n
        if ByteString.null bs
            then pure Nothing
            else go (bs : acc) (n - ByteString.length bs)

{- | Parses a packet and hands the query to the handler; a response goes
through the transport's own send, with an OPT record if the query had one.
-}
handlePacket ::
    Runtime ->
    Handler ->
    Transport ->
    SockAddr ->
    ByteString ->
    (Request -> DNS.DNSMessage -> IO ()) ->
    IO ()
handlePacket rt handler transport addr bs send =
    case parseDNS bs of
        Left err -> runTracer (tracer rt) $ ParsingError err
        Right q -> do
            let req = Request addr transport q
            runTracer (tracer rt) $ HandlingRequest req
            handler req (reply req)
  where
    reply :: Request -> Response -> IO ()
    reply req rsp = do
        runTracer (tracer rt) $ RequestHandled req rsp
        case rsp of
            RespondMessage resp -> send req (withEDNS (requestMessage req) resp)
            Ignore _ -> pure ()

    parseDNS :: ByteString -> Either DNS.DNSError DNS.DNSMessage
    parseDNS raw = do
        q <- DNS.decode raw
        if DNS.qOrR (DNS.flags (DNS.header q)) == DNS.QR_Query
            then return q
            else Left DNS.FormatError
