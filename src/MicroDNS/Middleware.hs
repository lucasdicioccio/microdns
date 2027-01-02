{-# LANGUAGE OverloadedStrings #-}

{- | Combining handlers, and the middlewares most servers want. Middlewares
compose with @(.)@, the outermost first; see "Writing a middleware" in the
README.
-}
module MicroDNS.Middleware (
    -- * falling through
    declining,
    tryInOrder,

    -- * routing
    onlyWhen,
    forTypes,
    forZone,
    routeZones,

    -- * stock middlewares
    catchExceptions,
    observe,
    traceRequests,
    countRequests,
    countRequestsNamed,
    rewriteResponse,
) where

import Control.Exception (SomeException, throwIO)
import Data.Foldable (traverse_)
import Data.IORef (newIORef, readIORef, writeIORef)
import Data.List (sortOn)
import Data.Ord (Down (..))
import qualified Data.Text as Text
import qualified Data.Text.Encoding as Text
import qualified Data.Text.Encoding.Error as Text
import qualified Network.DNS as DNS
import Prod.Tracer (Tracer, runTracer)
import qualified Prometheus as Prometheus

import MicroDNS.DAI
import MicroDNS.Handler (Apex, apexName, inZone, normalizeName)
import MicroDNS.Runtime
import MicroDNS.Transport (transportLabel)

-- | Declines every request.
declining :: Handler
declining _ respond = respond Decline

{- | Asks each handler in turn until one does not decline. Declines when they
all do. An 'Ignore' is an answer: it ends the search.
-}
tryInOrder :: [Handler] -> Handler
tryInOrder = foldr orElse declining
  where
    orElse :: Handler -> Handler -> Handler
    orElse first next req respond =
        first req $ \rsp ->
            case rsp of
                Decline -> next req respond
                _ -> respond rsp

-- | Declines the requests that do not pass the test, before the handler.
onlyWhen :: (Request -> Bool) -> Middleware
onlyWhen test handler req respond
    | test req = handler req respond
    | otherwise = respond Decline

{- | Only the requests for these record types. A request with several questions
passes when all of them do, one without questions never does.
-}
forTypes :: [DNS.TYPE] -> Middleware
forTypes types = onlyWhen $ allQuestions $ \q -> DNS.qtype q `elem` types

-- | Only the requests for the apex or a name below it, as in 'routeZones'.
forZone :: Apex -> Middleware
forZone apex handler = routeZones [(apex, handler)]

{- | Gives a request to the handler of the closest zone holding its name (the
longest apex), wherever it is in the list. Declines a name outside every
zone. When the closest zone's handler declines, the wider zones are not
asked. A request with several questions needs a zone that holds them all.
-}
routeZones :: [(Apex, Handler)] -> Handler
routeZones routes req respond =
    case filter holds closestFirst of
        ((_, handler) : _) -> handler req respond
        [] -> respond Decline
  where
    closestFirst = sortOn (Down . Text.length . apexName . fst) routes
    holds (apex, _) = allQuestions (inZone (apexName apex) . normalizeName . DNS.qname) req

allQuestions :: (DNS.Question -> Bool) -> Request -> Bool
allQuestions test req = not (null qs) && all test qs
  where
    qs = requestQuestions req

{- | Answers SERVFAIL when the handler throws before responding, after running
the hook ('reportException' traces and counts). What is thrown later goes
through, the server deals with it, and so do asynchronous exceptions, such as
a timeout or the cancellation of the server.
-}
catchExceptions :: (Request -> SomeException -> IO ()) -> Middleware
catchExceptions onException handler req respond = do
    responded <- newIORef False
    result <- trySync $ handler req $ \rsp -> writeIORef responded True >> respond rsp
    case result of
        Right () -> pure ()
        Left err -> do
            late <- readIORef responded
            if late
                then throwIO err
                else do
                    onException req err
                    respond $ RespondMessage $ errorResponse DNS.ServFail req

-- | Runs an action on each request, and one on its response before it is sent.
observe :: (Request -> IO ()) -> (Request -> Response -> IO ()) -> Middleware
observe onRequest onResponse handler req respond = do
    onRequest req
    handler req $ \rsp -> onResponse req rsp >> respond rsp

-- | Traces 'HandlingRequest' and 'RequestHandled'.
traceRequests :: Tracer IO Trace -> Middleware
traceRequests t =
    observe (runTracer t . HandlingRequest) (\req -> runTracer t . RequestHandled req)

{- | Counts messages, then their questions, responses and answer records, or
the reason of an 'Ignore'. The questions of an ignored request are left out:
each new name asked is a label kept in memory, and whoever floods the server
chooses the names.
-}
countRequests :: Counters -> Middleware
countRequests = countRequestsNamed id

{- | The same, with the questions counted under another name: for a zone with more
names than there should be labels.
-}
countRequestsNamed :: (Text.Text -> Text.Text) -> Counters -> Middleware
countRequestsNamed rename cnt = observe countRequest $ \req rsp -> countQuestions req rsp >> countResponse rsp
  where
    countRequest :: Request -> IO ()
    countRequest req =
        Prometheus.withLabel (cnt_messages cnt) (transportLabel $ requestTransport req) Prometheus.incCounter

    countQuestions :: Request -> Response -> IO ()
    countQuestions _ (Ignore _) = pure ()
    countQuestions req _ = traverse_ countQuestion $ requestQuestions req

    countQuestion :: DNS.Question -> IO ()
    countQuestion q = do
        let fqdn = rename $ Text.decodeUtf8With Text.lenientDecode $ DNS.qname q
        let qtype = Text.pack $ show $ DNS.qtype q
        Prometheus.withLabel (cnt_questions cnt) (fqdn, qtype) Prometheus.incCounter

    countResponse :: Response -> IO ()
    countResponse (RespondMessage resp) = do
        Prometheus.incCounter $ cnt_responses cnt
        _ <- Prometheus.addCounter (cnt_rrs cnt) (fromIntegral $ length $ DNS.answer resp)
        pure ()
    countResponse (Ignore reason) = Prometheus.withLabel (cnt_ignores cnt) reason Prometheus.incCounter
    countResponse Decline = pure ()

{- | Changes the messages a handler responds with. 'Ignore' and 'Decline' are
left alone.
-}
rewriteResponse :: (Request -> DNS.DNSMessage -> IO DNS.DNSMessage) -> Middleware
rewriteResponse rewrite handler req respond =
    handler req $ \rsp ->
        case rsp of
            RespondMessage resp -> respond . RespondMessage =<< rewrite req resp
            _ -> respond rsp
