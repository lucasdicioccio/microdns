{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

{- | The combinators and middlewares of "MicroDNS.Middleware" on their own, then
handlers that throw under the real UDP and TCP servers.
-}
module MiddlewareSpec (middlewareChecks) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (AsyncCancelled (..), cancel, waitCatch, withAsync)
import Control.Concurrent.MVar (newEmptyMVar, putMVar, takeMVar)
import Control.Exception (bracket, throwIO, try)
import qualified Data.ByteString.Char8 as Char8
import Data.IORef (modifyIORef', newIORef, readIORef)
import Data.Maybe (isJust, isNothing)
import qualified Data.IP as IP
import Data.Streaming.Network.Internal (HostPreference (..))
import Data.Text (Text)
import qualified Data.Vault.Lazy as Vault
import qualified Network.DNS as DNS
import Network.Socket
import Prod.Tracer (Tracer (..))
import qualified Prod.Tracer as Tracer
import qualified Prometheus as Prometheus
import System.Timeout (timeout)

import MicroDNS.DAI
import MicroDNS.Handler
import MicroDNS.Middleware
import MicroDNS.Runtime
import MicroDNS.Server (serve)
import ServerSpec hiding (serverChecks)

middlewareChecks :: [(String, IO Bool)]
middlewareChecks =
    fallThrough <> routing <> stock <> sources <> serving

-- what a handler responded, in short
data Got = Records [DNS.ResourceRecord] | Code DNS.RCODE | Ignored Text | Declined
    deriving (Show, Eq)

got :: Response -> Got
got (Ignore reason) = Ignored reason
got Decline = Declined
got (RespondMessage m) = case DNS.rcode $ DNS.flags $ DNS.header m of
    DNS.NoErr -> Records $ DNS.answer m
    code -> Code code

request :: [(DNS.Domain, DNS.TYPE)] -> Request
request qs =
    newRequest (SockAddrInet 5353 loopback) UDP $
        DNS.defaultQuery
            { DNS.header = (DNS.header DNS.defaultQuery){DNS.identifier = 7}
            , DNS.question = [DNS.Question name qtype | (name, qtype) <- qs]
            }

-- | Every response a handler gives to a request, in order.
responses :: Handler -> Request -> IO [Response]
responses handler req = do
    ref <- newIORef []
    handler req $ \rsp -> modifyIORef' ref (<> [rsp])
    readIORef ref

ask :: Handler -> [(DNS.Domain, DNS.TYPE)] -> IO [Got]
ask handler qs = map got <$> responses handler (request qs)

askA :: Handler -> DNS.Domain -> IO [Got]
askA handler name = ask handler [(name, DNS.A)]

txt :: DNS.Domain -> DNS.ResourceRecord
txt val = DNS.ResourceRecord "answer." DNS.TXT DNS.classIN 300 $ DNS.RD_TXT val

saying :: DNS.Domain -> Handler
saying val _ respond = respond $ RespondMessage DNS.defaultResponse{DNS.answer = [txt val]}

said :: DNS.Domain -> [Got]
said val = [Records [txt val]]

ignoring, throwing :: Handler
ignoring _ respond = respond $ Ignore "test"
throwing _ _ = throwIO $ userError "boom"

fallThrough :: [(String, IO Bool)]
fallThrough =
    [ ("tryInOrder: a declined request goes to the next handler", (== said "b") <$> askA (tryInOrder [declining, saying "b", saying "c"]) "x.")
    , ("tryInOrder: a handler after the answer is not run", (== said "a") <$> askA (tryInOrder [saying "a", throwing]) "x.")
    , ("tryInOrder: an ignored request goes no further", (== [Ignored "test"]) <$> askA (tryInOrder [ignoring, saying "b"]) "x.")
    , ("tryInOrder: declines when all do", (== [Declined]) <$> askA (tryInOrder [declining, declining]) "x.")
    , ("tryInOrder: declines without handlers", (== [Declined]) <$> askA (tryInOrder []) "x.")
    ]

routing :: [(String, IO Bool)]
routing =
    [ ("routeZones: the closest zone wins", (== said "acme") <$> askA zones "id.acme.example.com.")
    , ("routeZones: whatever the order", (== said "acme") <$> askA (routeZones $ reverse zoneList) "id.acme.example.com.")
    , ("routeZones: an apex is in its zone", (== said "acme") <$> askA zones "acme.example.com.")
    , ("routeZones: any case, with or without a trailing dot", (== said "acme") <$> askA zones "ID.Acme.EXAMPLE.com")
    , ("routeZones: other names of the wider zone", (== said "example") <$> askA zones "www.example.com.")
    , ("routeZones: whole labels only", (== [Declined]) <$> askA zones "notexample.com.")
    , ("routeZones: declines a name outside every zone", (== [Declined]) <$> askA zones "example.org.")
    ,
        ( "routeZones: when the closest zone declines, the wider one is not asked"
        , (== [Declined]) <$> askA (routeZones [(apexify "example.com", saying "wide"), (apexify "a.example.com", declining)]) "a.example.com."
        )
    ,
        ( "routeZones: several questions go to the zone that holds them all"
        , (== said "example") <$> ask zones [("id.acme.example.com.", DNS.A), ("www.example.com.", DNS.A)]
        )
    , ("routeZones: declines a request without questions", (== [Declined]) <$> ask zones [])
    ,
        ( "forZone: a sub-zone mounted before the rest"
        , do
            let handler = tryInOrder [forZone (apexify "acme.example.com") $ saying "acme", saying "rest"]
            inside <- askA handler "id.acme.example.com."
            outside <- askA handler "www.example.com."
            pure $ inside == said "acme" && outside == said "rest"
        )
    , ("forTypes: passes a listed type", (== said "txt") <$> ask onlyTxt [("x.", DNS.TXT)])
    , ("forTypes: declines another type", (== [Declined]) <$> ask onlyTxt [("x.", DNS.A)])
    , ("forTypes: declines when one question has another type", (== [Declined]) <$> ask onlyTxt [("x.", DNS.TXT), ("x.", DNS.A)])
    , ("onlyWhen: a declined request does not reach the handler", (== [Declined]) <$> askA (onlyWhen (const False) throwing) "x.")
    ]
  where
    onlyTxt = forTypes [DNS.TXT, DNS.CAA] $ saying "txt"
    zones = routeZones zoneList
    zoneList = [(apexify "example.com", saying "example"), (apexify "acme.example.com", saying "acme")]

stock :: [(String, IO Bool)]
stock =
    [
        ( "catchExceptions: SERVFAIL for this query, and the hook runs once"
        , do
            errors <- newIORef (0 :: Int)
            rsps <- responses (catchExceptions (\_ _ -> modifyIORef' errors (+ 1)) throwing) $ request [("x.", DNS.A)]
            count <- readIORef errors
            pure $ case rsps of
                [RespondMessage m] ->
                    count == 1
                        && got (RespondMessage m) == Code DNS.ServFail
                        && DNS.identifier (DNS.header m) == 7
                        && DNS.question m == [DNS.Question "x." DNS.A]
                _ -> False
        )
    , ("catchExceptions: leaves other responses alone", (== [Declined]) <$> askA (catchExceptions unexpected declining) "x.")
    ,
        ( "catchExceptions: what is thrown after the response goes through, without a second response"
        , do
            ref <- newIORef (0 :: Int)
            let handler req respond = saying "a" req respond >> throwIO (userError "late")
            result <- try (catchExceptions unexpected handler (request []) $ \_ -> modifyIORef' ref (+ 1)) :: IO (Either IOError ())
            count <- readIORef ref
            pure $ either (const True) (const False) result && count == 1
        )
    ,
        ( "catchExceptions: an asynchronous exception goes through"
        , do
            result <- try (askA (catchExceptions unexpected $ \_ _ -> throwIO AsyncCancelled) "x.") :: IO (Either AsyncCancelled [Got])
            pure $ either (const True) (const False) result
        )
    ,
        ( "catchExceptions: a timeout around it still works"
        , isNothing <$> timeout 50_000 (askA (catchExceptions unexpected $ \_ _ -> threadDelay 5_000_000) "x.")
        )
    ,
        ( "observe: sees the request, then the response, before it is sent"
        , do
            ref <- newIORef []
            let note x = modifyIORef' ref (<> [x :: Text])
            observe (\_ -> note "request") (\_ _ -> note "response") (saying "a") (request []) $ \_ -> note "sent"
            (== ["request", "response", "sent"]) <$> readIORef ref
        )
    ,
        ( "traceRequests: traces the request and the response"
        , do
            ref <- newIORef []
            _ <- askA (traceRequests (Tracer $ \t -> modifyIORef' ref (<> [t])) $ saying "a") "x."
            traces <- readIORef ref
            pure $ case traces of
                [HandlingRequest _, RequestHandled _ (RespondMessage _)] -> True
                _ -> False
        )
    ,
        ( "countRequests: messages, questions unless ignored, responses, records and reasons to ignore"
        , do
            cnt <- initCounters
            _ <- ask (countRequests cnt $ saying "a") [("x.", DNS.A), ("y.", DNS.TXT)]
            _ <- askA (countRequests cnt ignoring) "flood."
            _ <- askA (countRequests cnt declining) "x."
            messages <- Prometheus.getVectorWith (cnt_messages cnt) Prometheus.getCounter
            questions <- Prometheus.getVectorWith (cnt_questions cnt) Prometheus.getCounter
            sent <- Prometheus.getCounter $ cnt_responses cnt
            rrs <- Prometheus.getCounter $ cnt_rrs cnt
            ignores <- Prometheus.getVectorWith (cnt_ignores cnt) Prometheus.getCounter
            pure $
                messages == [("udp", 3)]
                    && questions == [(("x.", "A"), 2), (("y.", "TXT"), 1)]
                    && (sent, rrs) == (1, 1)
                    && ignores == [("test", 1)]
        )
    , ("rewriteResponse: changes the message", (== [Records []]) <$> askA (rewriteResponse (\_ m -> pure m{DNS.answer = []}) $ saying "a") "x.")
    , ("rewriteResponse: is not run without a message", (== [Ignored "test"]) <$> askA (rewriteResponse (\_ _ -> throwIO $ userError "run") ignoring) "x.")
    ]
  where
    unexpected _ err = putStrLn $ "unexpected: " <> show err

sources :: [(String, IO Bool)]
sources =
    [
        ( "withRecords: the outer source comes first"
        , (== [Records [a 1, a 2]]) <$> askA (withRecords (pure [a 1]) . withRecords (pure [a 2]) $ answerFromRecords []) "x."
        )
    , ("withRecords: no source, no records", (== [Records []]) <$> askA (answerFromRecords []) "x.")
    ,
        ( "requestVault: a handler sees what a middleware attached"
        , do
            key <- Vault.newKey
            let attach handler req = handler req{requestVault = Vault.insert key "seen" $ requestVault req}
                handler req = saying (maybe "not seen" id $ Vault.lookup key $ requestVault req) req
            (== said "seen") <$> askA (attach handler) "x."
        )
    ]
  where
    a n = DNS.ResourceRecord "x." DNS.A DNS.classIN 300 $ DNS.RD_A $ IP.toIPv4 [192, 0, 2, n]

serving :: [(String, IO Bool)]
serving =
    [ ("server over UDP: goes on after handlers that throw", withServer moody $ \rt port -> goesOn rt (askUDP loopback port))
    , ("server over TCP: goes on after handlers that throw", withServer moody $ \rt port -> goesOn rt (askTCP loopback port))
    ,
        ( "server over TCP: a connection outlives a handler that throws"
        , withServer moody $ \_ port -> withSocket Stream $ \skt -> do
            connect skt $ SockAddrInet port loopback
            let askHere name = either (const Nothing) (Just . got . RespondMessage) . DNS.decode <$> askOnTCP skt name DNS.A
            answers <- timeout 2_000_000 $ traverse askHere ["throws.", "fine."]
            pure $ answers == Just [Just $ Code DNS.ServFail, Just $ Records [txt "fine"]]
        )
    ,
        ( "server: cancelling it stops it while a handler runs"
        , do
            started <- newEmptyMVar
            port <- freePort
            rt <- initRuntime (Host "127.0.0.1") (fromIntegral port) Nothing Tracer.silent
            let stuck _ _ = putMVar started () >> threadDelay 60_000_000
            withAsync (serve rt stuck) $ \server -> withAsync (askUDP loopback port "x." DNS.A) $ \_ -> do
                running <- timeout 5_000_000 $ takeMVar started
                stopped <- timeout 5_000_000 $ cancel server >> waitCatch server
                mapM_ close $ dnsUdpSockets rt
                pure $ isJust running && maybe False (either (const True) (const False)) stopped
        )
    ]
  where
    goesOn :: Runtime -> (DNS.Domain -> DNS.TYPE -> IO (Maybe DNS.DNSMessage)) -> IO Bool
    goesOn rt askServer = do
        let askGot name = fmap (got . RespondMessage) <$> askServer name DNS.A
        answers <- traverse askGot ["throws.", "hides.", "late.", "declines.", "fine."]
        ignored <- askGot "ignores."
        final <- askGot "fine."
        exceptions <- Prometheus.getCounter $ cnt_exceptions $ counters rt
        pure $
            answers == [servfail, servfail, fine, Just $ Code DNS.Refused, fine]
                && isNothing ignored
                && final == fine
                && exceptions == 3
    servfail = Just $ Code DNS.ServFail
    fine = Just $ Records [txt "fine"]

-- | Behaves as the queried name says, with no 'catchExceptions' around it.
moody :: Handler
moody req respond =
    case map DNS.qname $ requestQuestions req of
        ["throws."] -> throwing req respond
        -- the exception hides in the message until it is encoded
        ["hides."] -> respond $ RespondMessage DNS.defaultResponse{DNS.answer = [txt $ Char8.pack $ error "hidden"]}
        ["late."] -> saying "fine" req respond >> throwing req respond
        ["declines."] -> declining req respond
        ["ignores."] -> ignoring req respond
        _ -> saying "fine" req respond

-- | Serves a handler over UDP and TCP on a free port of 127.0.0.1.
withServer :: Handler -> (Runtime -> PortNumber -> IO a) -> IO a
withServer handler act = do
    port <- freePort
    bracket
        (initRuntime (Host "127.0.0.1") (fromIntegral port) (Just defaultTcpSettings) Tracer.silent)
        (\rt -> mapM_ close $ dnsUdpSockets rt <> dnsTcpSockets rt)
        (\rt -> withAsync (serve rt handler) $ \_ -> act rt port)
