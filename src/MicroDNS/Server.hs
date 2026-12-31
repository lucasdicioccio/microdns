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
import Control.Exception (SomeException, evaluate, try)
import Control.Monad (forever, join, unless, void, when)
import Data.ByteString (ByteString)
import qualified Data.ByteString as ByteString
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef, writeIORef)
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
        handlePacket rt handler UDP addr bs encode $ \resp -> void $ sendTo skt resp addr
  where
    encode :: Request -> DNS.DNSMessage -> (Bool, ByteString)
    encode req = fitResponse (udpPayloadLimit $ requestMessage req)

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
        let send :: ByteString -> IO ()
            send resp = withMVar sendLock $ \_ -> sendAll conn (frame resp)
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
                                handlePacket rt handler TCP addr bs encode send
                                loop
        loop
      where
        encode :: Request -> DNS.DNSMessage -> (Bool, ByteString)
        encode _ = fitResponse tcpPayloadLimit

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

{- | Parses a packet and hands the query to the handler; the response goes
through the transport's own encoding (with an OPT record if the query had
one) and send.

Returns normally whatever the handler does: an exception it throws, or that hides in
its response, is reported and the client gets SERVFAIL when it got nothing
yet. Asynchronous exceptions go through.
-}
handlePacket ::
    Runtime ->
    Handler ->
    Transport ->
    SockAddr ->
    ByteString ->
    (Request -> DNS.DNSMessage -> (Bool, ByteString)) ->
    (ByteString -> IO ()) ->
    IO ()
handlePacket rt handler transport addr bs encode send =
    case parseDNS bs of
        Left err -> runTracer (tracer rt) $ ParsingError err
        Right q -> do
            let req = newRequest addr transport q
            settled <- newIORef False
            result <- trySync $ handler req (reply req settled)
            case result of
                Right () -> pure ()
                Left err -> do
                    reportException rt req err
                    done <- readIORef settled
                    unless done $
                        either (reportException rt req) pure
                            =<< trySync (sendMessage req settled $ errorResponse DNS.ServFail req)
  where
    reply :: Request -> IORef Bool -> Response -> IO ()
    reply req settled rsp =
        case rsp of
            RespondMessage resp -> sendMessage req settled resp
            Ignore _ -> writeIORef settled True
            Decline -> sendMessage req settled $ errorResponse DNS.Refused req

    -- encodes the whole message before sending any of it: encoding may throw
    sendMessage :: Request -> IORef Bool -> DNS.DNSMessage -> IO ()
    sendMessage req settled resp = do
        let (truncated, encoded) = encode req $ withEDNS (requestMessage req) resp
        _ <- evaluate encoded
        writeIORef settled True
        when truncated $ do
            Prometheus.incCounter $ cnt_truncated $ counters rt
            runTracer (tracer rt) $ ResponseTruncated req
        sent <- try $ send encoded
        either (runTracer (tracer rt) . ResponseNotSent req) pure sent

    parseDNS :: ByteString -> Either DNS.DNSError DNS.DNSMessage
    parseDNS raw = do
        q <- DNS.decode raw
        if DNS.qOrR (DNS.flags (DNS.header q)) == DNS.QR_Query
            then return q
            else Left DNS.FormatError
