{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

{- | An ACME order from end to end: certbot, with the hook of the examples, asks
Pebble (Let's Encrypt's test server) for a certificate of a domain and its
wildcard. The domain is served by one microdns and delegates its challenge, with
a CNAME, to the challenge zone of another one.

Needs the two programs, and @openssl@ and @curl@. Everything listens on
127.0.0.1. Pebble gives its DNS server one query per name and expects it to
follow CNAMEs, so there is a small resolver in between.
-}
module AcmeSpec (acmeChecks) where

import Control.Concurrent.Async (withAsync)
import Control.Exception (IOException, finally, try)
import Data.ByteString (ByteString)
import qualified Data.ByteString as ByteString
import qualified Data.ByteString.Char8 as Char8
import Data.Foldable (traverse_)
import Data.IORef
import Data.List (isInfixOf, nub)
import Data.Maybe (fromMaybe, listToMaybe)
import qualified Network.DNS as DNS
import Network.Socket
import Prod.Tracer (silent)
import System.Directory (createDirectory, getCurrentDirectory)
import System.Environment (getEnvironment, lookupEnv)
import System.Exit (ExitCode (..))
import System.IO (IOMode (..), withFile)
import System.IO.Temp (withSystemTempDirectory)
import System.Process

import ChallengeSpec
import MicroDNS.DAI
import MicroDNS.Runtime (Runtime (..), defaultTcpSettings, initRuntime)
import MicroDNS.Server (serve)
import RegistrationSpec
import ServerSpec

-- | The checks, or why there are none.
acmeChecks :: IO (Either String [(String, IO Bool)])
acmeChecks = do
    pebble <- lookupEnv "MICRODNS_TEST_PEBBLE"
    certbot <- lookupEnv "MICRODNS_TEST_CERTBOT"
    pure $ case (pebble, certbot) of
        (Just p, Just c) -> Right [("certbot gets a certificate from Pebble through a CNAME to the challenge zone", order p c)]
        _ -> Left "set MICRODNS_TEST_PEBBLE and MICRODNS_TEST_CERTBOT to the paths of these programs to run them"

order :: FilePath -> FilePath -> IO Bool
order pebble certbot = withSystemTempDirectory "microdns-acme" $ \dir -> do
    flags <- withChallengeKeys dir
    enroller <- token dir ["--grant", enrolGrant]
    challengePort <- freePort
    webPort <- freePort
    domainPort <- freePort
    domainWebPort <- freePort
    let service act =
            withMicrodnsAuth (const $ pure flags) ["A example.com. 127.0.0.1"] webPort challengePort [] $ \_ mdns -> do
                _ <- untilJust mdns $ http webPort "GET" "/metrics" []
                act
    mostValues <- newIORef 0
    let orders tenant act =
            withDomain tenant domainWebPort domainPort $
                withResolver [("customer.example.", domainPort), ("challenges.example.com.", challengePort)] mostValues $ \resolverPort ->
                    withPebble dir pebble resolverPort act
    (first, tenant) <- service $ do
        tenant <- enrol webPort enroller
        writeTenant dir webPort tenant
        fmap (\ok -> (ok, tenant)) . orders tenant $ \directory -> do
            -- Pebble does check: nothing is published (NXDOMAIN), nothing is issued
            (refused, why) <- certbotRun dir certbot directory "true" "true"
            missing <- check ("an order without the values: " <> why) $ refused /= ExitSuccess && "returned an unsuccessful response: 3" `isInfixOf` why
            atomicModifyIORef' mostValues $ const (0, ())
            (code, output) <- certbotRun dir certbot directory "add" "remove"
            issued <- check ("the order: " <> output) $ code == ExitSuccess
            names <- certificateNames dir
            both <- check ("the names of the certificate: " <> names) $ all (`isInfixOf` names) ["DNS:customer.example", "DNS:*.customer.example"]
            together <- readIORef mostValues >>= \n -> check ("values at once: " <> show n) $ n == 2
            cleaned <- fmap DNS.answer <$> askUDP loopback challengePort (enrolledName tenant) DNS.TXT
            gone <- check ("the values are deleted: " <> show cleaned) $ cleaned == Just []
            pure $ and [missing, issued, both, together, gone]
    -- the service restarts, the tenant and its CNAME stay as they are
    second <- service . orders tenant $ \directory -> do
        (code, output) <- certbotRun dir certbot directory "add" "remove"
        check ("the order after a restart: " <> output) $ code == ExitSuccess
    pure $ first && second

-- | The file that the hook reads.
writeTenant :: FilePath -> PortNumber -> Enrolled -> IO ()
writeTenant dir webPort tenant = do
    createDirectory $ dir <> "/tenants"
    ByteString.writeFile (dir <> "/tenants/customer.example") $
        Char8.unlines
            [ "url=http://127.0.0.1:" <> Char8.pack (show webPort)
            , "leaf=" <> enrolledLeaf tenant
            , "apex=challenges.example.com."
            , "token=" <> enrolledToken tenant
            ]

-- | The name server of the domain, which only has the CNAME.
withDomain :: Enrolled -> PortNumber -> PortNumber -> IO a -> IO a
withDomain tenant webPort port act =
    withMicrodnsAuth (const $ pure []) zone webPort port [] $ \_ mdns -> do
        _ <- untilAnswer mdns $ askUDP loopback port "customer.example." DNS.A
        act
  where
    zone =
        [ "microdns:apex customer.example."
        , "A customer.example. 127.0.0.1"
        , "CNAME _acme-challenge.customer.example. " <> Char8.unpack (enrolledName tenant)
        ]

{- | Answers from the servers of some zones, following CNAMEs from one to the
other. Notes the most TXT values that an answer had. Pebble asks over TCP.
-}
withResolver :: [(DNS.Domain, PortNumber)] -> IORef Int -> (PortNumber -> IO a) -> IO a
withResolver zones mostValues act = do
    port <- freePort
    rt <- initRuntime "127.0.0.1" (fromIntegral port) (Just defaultTcpSettings) silent
    withAsync (serve rt answerQuestions `finally` traverse_ close (dnsUdpSockets rt <> dnsTcpSockets rt)) $ const $ act port
  where
    answerQuestions :: Handler
    answerQuestions req respond = do
        (rcodes, answers) <- unzip <$> traverse (\q -> resolve (5 :: Int) (DNS.qname q) (DNS.qtype q)) (requestQuestions req)
        let values = length [() | DNS.ResourceRecord{DNS.rdata = DNS.RD_TXT _} <- concat answers]
        atomicModifyIORef' mostValues $ \n -> (max n values, ())
        let message = errorResponse (fromMaybe DNS.NoErr $ listToMaybe rcodes) req
        respond $ RespondMessage message{DNS.answer = concat answers}

    resolve 0 _ _ = pure (DNS.ServFail, [])
    resolve n name qtype =
        case [port | (zone, port) <- zones, zone == dotted name || ("." <> zone) `ByteString.isSuffixOf` dotted name] of
            [] -> pure (DNS.NameErr, [])
            (port : _) -> do
                reply <- askUDP loopback port name qtype
                let answers = maybe [] DNS.answer reply
                    rcode = maybe DNS.ServFail (DNS.rcode . DNS.flags . DNS.header) reply
                case [target | DNS.ResourceRecord{DNS.rdata = DNS.RD_CNAME target} <- answers] of
                    (target : _) | all ((== DNS.CNAME) . DNS.rrtype) answers -> fmap (answers <>) <$> resolve (n - 1) target qtype
                    _ -> pure (rcode, nub answers)

    dotted :: ByteString -> ByteString
    dotted name = if "." `ByteString.isSuffixOf` name then name else name <> "."

-- | Runs Pebble, and gives the URL of its directory.
withPebble :: FilePath -> FilePath -> PortNumber -> (String -> IO a) -> IO a
withPebble dir pebble resolverPort act = do
    port <- freePort
    managementPort <- freePort
    (code, _, err) <-
        readProcessWithExitCode
            "openssl"
            (words "req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1" <> ["-keyout", dir <> "/pebble.key", "-out", dir <> "/pebble.crt"])
            ""
    if code == ExitSuccess then pure () else error err
    writeFile (dir <> "/pebble.json") $
        "{\"pebble\":{\"listenAddress\":\"127.0.0.1:"
            <> show port
            <> "\",\"managementListenAddress\":\"127.0.0.1:"
            <> show managementPort
            <> "\",\"certificate\":"
            <> show (dir <> "/pebble.crt")
            <> ",\"privateKey\":"
            <> show (dir <> "/pebble.key")
            <> ",\"httpPort\":5002,\"tlsPort\":5001,\"ocspResponderURL\":\"\",\"externalAccountBindingRequired\":false}}"
    environment <- getEnvironment
    let settings = [("PEBBLE_VA_NOSLEEP", "1"), ("PEBBLE_WFE_NONCEREJECT", "0"), ("PEBBLE_AUTHZREUSE", "0")]
        -- would make it accept anything
        kept = filter ((/= "PEBBLE_VA_ALWAYS_VALID") . fst) environment
    withFile (dir <> "/pebble.log") AppendMode $ \logs -> do
        let cmd = (proc pebble ["-config", dir <> "/pebble.json", "-dnsserver", "127.0.0.1:" <> show resolverPort, "-strict"]){env = Just $ settings <> kept, std_out = UseHandle logs, std_err = UseHandle logs}
        withCreateProcess cmd $ \_ _ _ process -> do
            _ <- untilJust process $ withSocket Stream $ \skt ->
                either (const Nothing) Just <$> (try (connect skt $ SockAddrInet port loopback) :: IO (Either IOException ()))
            act $ "https://127.0.0.1:" <> show port <> "/dir"

-- | One order, with an action of the hook script to publish and one to clean up.
certbotRun :: FilePath -> FilePath -> String -> String -> String -> IO (ExitCode, String)
certbotRun dir certbot directory publish cleanUp = do
    here <- getCurrentDirectory
    environment <- getEnvironment
    let hook "true" = "true"
        -- certbot takes what is before the first space for the program
        hook action = here <> "/examples/certbot-hook.sh " <> action
        args =
            ["certonly", "--manual", "--preferred-challenges", "dns", "--server", directory, "--no-verify-ssl"]
                <> ["--manual-auth-hook", hook publish, "--manual-cleanup-hook", hook cleanUp]
                <> ["--config-dir", dir <> "/certbot", "--work-dir", dir <> "/work", "--logs-dir", dir <> "/logs"]
                <> ["--non-interactive", "--agree-tos", "--register-unsafely-without-email", "--force-renewal"]
                <> ["--cert-name", "customer", "-d", "customer.example", "-d", "*.customer.example"]
    (code, out, err) <- readCreateProcessWithExitCode (proc certbot args){env = Just $ ("MICRODNS_TENANTS", dir <> "/tenants") : environment} ""
    pure (code, out <> err)

certificateNames :: FilePath -> IO String
certificateNames dir = do
    (_, out, _) <- readProcessWithExitCode "openssl" ["x509", "-noout", "-ext", "subjectAltName", "-in", dir <> "/certbot/live/customer/fullchain.pem"] ""
    pure out
