{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

{- | The registration API of the microdns executable over HTTP, with keys and
tokens made by its own keygen and token commands.
-}
module RegistrationSpec (registrationChecks) where

import Control.Concurrent (threadDelay)
import Control.Exception (IOException, try)
import qualified Crypto.Hash.SHA256 as SHA256
import qualified Crypto.JOSE.JWS as JOSE
import qualified Data.Aeson as Aeson
import Data.ByteString (ByteString)
import qualified Data.ByteString as ByteString
import qualified Data.ByteString.Base16 as Base16
import qualified Data.ByteString.Char8 as Char8
import Data.List (isInfixOf)
import qualified Network.DNS as DNS
import Network.Socket
import Network.Socket.ByteString (recv, sendAll)
import System.Exit (ExitCode (..))
import System.IO.Temp (withSystemTempDirectory)
import System.Process
import System.Timeout (timeout)

import AuthorizationSpec (signedWith)
import MicroDNS.Token (generateSigningKey)
import ServerSpec

registrationChecks :: [(String, IO Bool)]
registrationChecks =
    [ ("tokens over HTTP: every route, allowed and refused", tokensOnly)
    , ("tokens and the HMAC side by side", bothMethods)
    , ("keygen does not overwrite, and keeps the private key to its owner", keygenFiles)
    , ("token refuses what it cannot sign", mintRefusals)
    , ("a server does not start with keys it cannot trust", startRefusals)
    ]

-- | A status code and a body.
type Reply = (Int, ByteString)

-- | Makes keys in a directory, and the flags to serve them.
withKeys :: FilePath -> IO [String]
withKeys dir = do
    (code, _, err) <- run ["keygen", "--privateKeyFile", dir <> "/private.jwk", "--publicKeysFile", dir <> "/public.jwks"]
    if code == ExitSuccess
        then pure ["--webTokenKeysFile", dir <> "/public.jwks", "--webTokenAudience", "test"]
        else error err

run :: [String] -> IO (ExitCode, String, String)
run args = readProcessWithExitCode "microdns" args ""

token :: FilePath -> [String] -> IO ByteString
token = tokenFor "test"

tokenFor :: String -> FilePath -> [String] -> IO ByteString
tokenFor audience dir args = do
    (code, out, err) <- run $ ["token", "--privateKeyFile", dir <> "/private.jwk", "--audience", audience] <> args
    if code == ExitSuccess then pure $ Char8.strip $ Char8.pack out else error err

homeGrant, listGrant, acmeGrant :: String
homeGrant = "{\"apex\":\"example.com.\",\"name\":{\"exact\":\"home\"},\"types\":[\"A\",\"AAAA\"],\"actions\":[\"set\"]}"
listGrant = "{\"apex\":\"example.com.\",\"name\":{\"exact\":\"home\"},\"types\":[\"A\"],\"actions\":[\"list\"]}"
acmeGrant = "{\"apex\":\"example.com.\",\"name\":{\"suffix\":\"acme\"},\"types\":[\"TXT\"],\"actions\":[\"set\"]}"

type Header = (ByteString, ByteString)

bearer :: ByteString -> [Header]
bearer t = [("Authorization", "Bearer " <> t)]

tokensOnly :: IO Bool
tokensOnly = do
    port <- freePort
    webPort <- freePort
    withMicrodnsAuth withKeys ["A example.com. 192.0.2.1"] webPort port [] $ \dir mdns -> do
        up <- untilJust mdns $ http webPort "GET" "/registrations" []
        home <- token dir ["--grant", homeGrant]
        lister <- token dir ["--grant", listGrant]
        acme <- token dir ["--grant", acmeGrant, "--grant", homeGrant]
        once <- token dir ["--grant", acmeGrant, "--singleUse"]
        elsewhere <- tokenFor "other" dir ["--grant", homeGrant]
        shortLived <- token dir ["--grant", homeGrant, "--validForSeconds", "1"]
        threadDelay 1_100_000
        stranger <- generateSigningKey
        forged <- signedWith stranger JOSE.EdDSA $ Aeson.object []

        let post path headers = http webPort "POST" path headers
            hmac = [("x-microdns-hmac", Base16.encode $ SHA256.hmac "unsafe" "home")]
        results <-
            sequence
                [ expect "list, no credentials" (403, "no-credentials") up
                , expect "a, no credentials" (403, "no-credentials") =<< post "/register/a/home/192.0.2.7" []
                , expect "a, an HMAC without a secret" (403, "disabled") =<< post "/register/a/home/192.0.2.7" hmac
                , expect "a, not a token" (401, "malformed") =<< post "/register/a/home/192.0.2.7" (bearer "x")
                , expect "a, another key" (401, "bad-signature") =<< post "/register/a/home/192.0.2.7" (bearer forged)
                , expect "a, another audience" (401, "wrong-audience") =<< post "/register/a/home/192.0.2.7" (bearer elsewhere)
                , expect "a, expired" (401, "expired") =<< post "/register/a/home/192.0.2.7" (bearer shortLived)
                , expect "txt, not covered" (403, "not-covered") =<< post "/register/txt/home/x" (bearer home)
                , expect "aaaa, another name" (403, "not-covered") =<< post "/register/aaaa/work/2001:db8::1" (bearer home)
                , expect "a, another apex" (403, "not-covered") =<< post "/register/a/home/192.0.2.7?apex=evil-example.com" (bearer home)
                , expect "auto, another name" (403, "not-covered") =<< post "/register/auto/work" (bearer home)
                , expect "list, not covered" (403, "not-covered") =<< http webPort "GET" "/registrations" (bearer home)
                , expect "nothing was registered" (200, "{\"registrations\":[]}") =<< http webPort "GET" "/registrations" (bearer lister)
                , status "a" 200 =<< post "/register/a/HOME/192.0.2.7" (bearer home)
                , answer port "a" "home.example.com." DNS.A [DNS.RD_A "192.0.2.7"]
                , status "txt below a suffix" 200 =<< post "/register/txt/_acme-challenge.www.acme/one" (bearer acme)
                , answer port "txt" "_acme-challenge.www.acme.example.com." DNS.TXT [DNS.RD_TXT "one"]
                , expect "txt beside the suffix" (403, "not-covered") =<< post "/register/txt/evil-acme/one" (bearer acme)
                , status "single use, first" 200 =<< post "/register/txt/acme/two" (bearer once)
                , expect "single use, again" (401, "replayed") =<< post "/register/txt/acme/three" (bearer once)
                , answer port "txt was not replayed" "acme.example.com." DNS.TXT [DNS.RD_TXT "two"]
                , listed "home.example.com." ["acme.example.com."] =<< http webPort "GET" "/registrations" (bearer lister)
                , status "a, not an address" 400 =<< post "/register/a/home/nope" (bearer home)
                , status "auto" 200 =<< post "/register/auto/home" (bearer home)
                , answer port "auto" "home.example.com." DNS.A [DNS.RD_A "127.0.0.1"]
                , status "aaaa replaces the a" 200 =<< post "/register/aaaa/home/2001:db8::1" (bearer home)
                , answer port "aaaa" "home.example.com." DNS.AAAA [DNS.RD_AAAA "2001:db8::1"]
                , answer port "no a left" "home.example.com." DNS.A []
                ]
        metrics <- maybe "" snd <$> http webPort "GET" "/metrics" []
        counted <-
            traverse
                (\(name, line) -> check name $ line `ByteString.isInfixOf` metrics)
                [ ("metric for " <> show outcome, "dyn_auth{method=\"token\",outcome=\"" <> outcome <> "\"}")
                | outcome <- ["authorized", "malformed", "bad-signature", "expired", "not-covered", "replayed"]
                ]
        logs <- ByteString.readFile $ dir <> "/log"
        silent <- check "no token in the logs" $ not $ any (\t -> any (`ByteString.isInfixOf` logs) $ drop 1 $ Char8.split '.' t) [home, lister, acme, once, forged, elsewhere, shortLived]
        traced <- check "refusals are in the logs" $ "NotCovered" `ByteString.isInfixOf` logs
        pure $ and $ results <> counted <> [silent, traced]

bothMethods :: IO Bool
bothMethods = do
    port <- freePort
    webPort <- freePort
    withMicrodnsAuth (\dir -> (<>) <$> withKeys dir <*> writeSecret dir) [] webPort port [] $ \dir mdns -> do
        up <- untilJust mdns $ http webPort "GET" "/registrations" []
        home <- token dir ["--grant", homeGrant]
        let hmac message = [("x-microdns-hmac", Base16.encode $ SHA256.hmac "unsafe" message)]
        and
            <$> sequence
                [ expect "list without the HMAC" (403, "no-credentials") up
                , status "a, HMAC" 200 =<< http webPort "POST" "/register/a/home/192.0.2.7?apex=example.com." (hmac "example.com.home")
                , status "txt, HMAC without apex" 200 =<< http webPort "POST" "/register/txt/any/thing" (hmac "any")
                , expect "a, wrong HMAC" (403, "bad-hmac") =<< http webPort "POST" "/register/a/home/192.0.2.7" (hmac "work")
                , status "a, token" 200 =<< http webPort "POST" "/register/a/home/192.0.2.8" (bearer home)
                , answer port "the token's" "home.example.com." DNS.A [DNS.RD_A "192.0.2.8"]
                , expect "a refused token with a good HMAC" (401, "malformed") =<< http webPort "POST" "/register/a/any/192.0.2.8" (bearer "x" <> hmac "any")
                , listed "any.example.com." [] =<< http webPort "GET" "/registrations" (hmac "GET /registrations")
                , do
                    logs <- ByteString.readFile $ dir <> "/log"
                    check "the HMAC is announced as deprecated" $ "--webHmacSecretFile is deprecated" `ByteString.isInfixOf` logs
                ]

keygenFiles :: IO Bool
keygenFiles = withSystemTempDirectory "microdns-test" $ \dir -> do
    _ <- withKeys dir
    before <- ByteString.readFile $ dir <> "/private.jwk"
    (code, _, _) <- run ["keygen", "--privateKeyFile", dir <> "/private.jwk", "--publicKeysFile", dir <> "/other"]
    after <- ByteString.readFile $ dir <> "/private.jwk"
    mode <- readProcess "stat" ["-c", "%a", dir <> "/private.jwk"] ""
    public <- ByteString.readFile $ dir <> "/public.jwks"
    pure $ code /= ExitSuccess && before == after && mode == "600\n" && not ("\"d\"" `ByteString.isInfixOf` public)

mintRefusals :: IO Bool
mintRefusals = withSystemTempDirectory "microdns-test" $ \dir -> do
    _ <- withKeys dir
    let refuses key args = do
            (code, out, _) <- run $ ["token", "--privateKeyFile", dir <> "/" <> key, "--audience", "test"] <> args
            pure $ code /= ExitSuccess && null out
    and
        <$> sequence
            [ refuses "private.jwk" []
            , refuses "private.jwk" ["--grant", "{}"]
            , refuses "private.jwk" ["--grant", homeGrant, "--validForSeconds", "0"]
            , refuses "public.jwks" ["--grant", homeGrant]
            ]

startRefusals :: IO Bool
startRefusals = withSystemTempDirectory "microdns-test" $ \dir -> do
    _ <- withKeys dir
    writeFile (dir <> "/empty") ""
    writeFile (dir <> "/none") "{\"keys\":[]}"
    let keys name = ["--webTokenKeysFile", dir <> "/" <> name, "--webTokenAudience", "test"]
    and
        <$> traverse
            (uncurry (stops dir))
            [ ("no key", keys "none")
            , ("not JSON", keys "empty")
            , ("a private key", keys "private.jwk")
            , ("missing", keys "missing")
            , ("--webTokenAudience", ["--webTokenKeysFile", dir <> "/public.jwks"])
            , ("--webTokenAudience", ["--webTokenAudience", "test"])
            , ("--webTokenAudience", ["--webTokenKeysFile", dir <> "/public.jwks", "--webTokenAudience", ""])
            , ("is empty", ["--webHmacSecretFile", dir <> "/empty"])
            ]
  where
    stops dir wanted flags = do
        port <- freePort
        webPort <- freePort
        writeFile (dir <> "/zone") "A example.com. 192.0.2.1\n"
        result <-
            timeout 10_000_000 . run $
                ["plain", "--dnsPort", show port, "--dnsApex", "example.com.", "--zoneFile", dir <> "/zone"]
                    <> ["--webPort", show webPort, "--webBindAddress", "127.0.0.1"]
                    <> flags
        check ("stops: " <> wanted) $ case result of
            Just (code, _, err) -> code /= ExitSuccess && wanted `isInfixOf` err
            Nothing -> False

check :: String -> Bool -> IO Bool
check name ok = do
    if ok then pure () else putStrLn $ "FAIL: " <> name
    pure ok

expect :: String -> Reply -> Maybe Reply -> IO Bool
expect name wanted got = check (name <> ": wanted " <> show wanted <> ", got " <> show got) $ got == Just wanted

status :: String -> Int -> Maybe Reply -> IO Bool
status name wanted got = check (name <> ": wanted " <> show wanted <> ", got " <> show got) $ fmap fst got == Just wanted

listed :: ByteString -> [ByteString] -> Maybe Reply -> IO Bool
listed name hidden got = check ("listing: " <> show got) $ case got of
    Just (200, body) -> name `ByteString.isInfixOf` body && not (any (`ByteString.isInfixOf` body) hidden)
    _ -> False

answer :: PortNumber -> String -> DNS.Domain -> DNS.TYPE -> [DNS.RData] -> IO Bool
answer port what name qtype wanted = do
    got <- fmap (map DNS.rdata . DNS.answer) <$> askUDP loopback port name qtype
    check (what <> ": wanted " <> show wanted <> ", got " <> show got) $ got == Just wanted

-- | One request, without a body; 'Nothing' when nothing answers.
http :: PortNumber -> ByteString -> ByteString -> [Header] -> IO (Maybe Reply)
http webPort method path headers =
    fmap (either (const Nothing) id) . tryIO . timeout 2_000_000 $ withSocket Stream $ \skt -> do
        connect skt $ SockAddrInet webPort loopback
        sendAll skt $
            mconcat $
                [method <> " " <> path <> " HTTP/1.0\r\nHost: localhost\r\nContent-Length: 0\r\n"]
                    <> [k <> ": " <> v <> "\r\n" | (k, v) <- headers]
                    <> ["\r\n"]
        (headerPart, rest) <- ByteString.breakSubstring "\r\n\r\n" <$> readAll skt
        case Char8.words headerPart of
            (_ : code : _) | Just (n, _) <- Char8.readInt code -> pure (n, ByteString.drop 4 rest)
            _ -> ioError $ userError "not an HTTP response"
  where
    tryIO :: IO a -> IO (Either IOException a)
    tryIO = try

    readAll skt = do
        bs <- recv skt 4096
        if ByteString.null bs then pure "" else (bs <>) <$> readAll skt
