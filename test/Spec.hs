{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Control.Exception (SomeException, try)
import Control.Monad (unless)
import qualified Data.ByteString as ByteString
import qualified Data.ByteString.Char8 as Char8
import qualified Data.IP as IP
import qualified Data.Text as Text
import Data.Word (Word16)
import qualified Net.IPv4 as IPv4
import qualified Network.DNS as DNS
import System.Exit (exitFailure)

import AcmeSpec (acmeChecks)
import AuthorizationSpec (authorizationChecks)
import ChallengeSpec (challengeChecks)
import MicroDNS.IPAddress (ipv4ToIP)
import MicroDNS.Transport
import MiddlewareSpec (middlewareChecks)
import RateLimitSpec (rateLimitChecks)
import RecordStoreSpec (recordStoreChecks)
import RegistrationSpec (registrationChecks)
import ServerSpec (serverChecks)
import SourcesSpec (sourcesChecks)

{- | POST /register/a parses the address with 'IPv4.decode' then stores
'ipv4ToIP' of it: the stored record must read back as the given address.
-}
registerAKeepsOctetOrder :: String -> Bool
registerAKeepsOctetOrder txt =
    case IPv4.decode (Text.pack txt) of
        Nothing -> False
        Just ip -> ipv4ToIP ip == IP.IPv4 (read txt)

-- | A query for TXT records, with or without EDNS.
query :: DNS.EDNSheader -> DNS.DNSMessage
query edns = (DNS.makeQuery 42 (DNS.Question "big.example.com." DNS.TXT) mempty){DNS.ednsHeader = edns}

-- | A response with n TXT records of 200 bytes each.
response :: Int -> DNS.DNSMessage
response n =
    DNS.defaultResponse
        { DNS.question = [DNS.Question "big.example.com." DNS.TXT]
        , DNS.answer =
            [ DNS.ResourceRecord "big.example.com." DNS.TXT DNS.classIN 300 (DNS.RD_TXT $ Char8.replicate 200 c)
            | c <- take n ['a' ..]
            ]
        }

decoded :: (Bool, ByteString.ByteString) -> Either DNS.DNSError DNS.DNSMessage
decoded = DNS.decode . snd

transportChecks :: [(String, Bool)]
transportChecks =
    [ ("no EDNS: UDP limit is 512", udpPayloadLimit (query DNS.NoEDNS) == 512)
    , ("EDNS 4096: UDP limit is capped at 1232", udpPayloadLimit (query $ edns 4096) == 1232)
    , ("EDNS 100: UDP limit is at least 512", udpPayloadLimit (query $ edns 100) == 512)
    , ("EDNS 900: UDP limit is 900", udpPayloadLimit (query $ edns 900) == 900)
    , ("a small response is not truncated", not $ fst $ fitResponse 512 $ response 1)
    , ("a large response is truncated", fst $ fitResponse 512 $ response 5)
    , ("a truncated response fits", ByteString.length (snd $ fitResponse 512 $ response 5) <= 512)
    ,
        ( "a truncated response has TC set, no answers and its question"
        , case decoded (fitResponse 512 $ response 5) of
            Right m ->
                DNS.trunCation (DNS.flags $ DNS.header m)
                    && null (DNS.answer m)
                    && DNS.question m == DNS.question (response 5)
            Left _ -> False
        )
    ,
        ( "an untruncated response keeps its answers and has no TC"
        , case decoded (fitResponse tcpPayloadLimit $ response 5) of
            Right m -> length (DNS.answer m) == 5 && not (DNS.trunCation $ DNS.flags $ DNS.header m)
            Left _ -> False
        )
    ,
        ( "an EDNS query gets an OPT record back"
        , DNS.ednsHeader (withEDNS (query $ edns 4096) (response 1)) == DNS.EDNSheader DNS.defaultEDNS
        )
    , ("a query without EDNS gets none back", DNS.ednsHeader (withEDNS (query DNS.NoEDNS) (response 1)) == DNS.NoEDNS)
    , ("frame prefixes the length", frame "abc" == ByteString.pack [0, 3] <> "abc")
    , ("frame length is big-endian", frame (ByteString.replicate 300 0) `startsWith` [1, 44])
    , ("frameLength reads frame's prefix", frameLength (ByteString.take 2 $ frame $ ByteString.replicate 65535 0) == Just 65535)
    , ("frameLength needs two bytes", frameLength "a" == Nothing)
    ]
  where
    edns :: Word16 -> DNS.EDNSheader
    edns size = DNS.EDNSheader DNS.defaultEDNS{DNS.ednsUdpSize = size}

    startsWith bs prefix = ByteString.unpack (ByteString.take (length prefix) bs) == prefix

main :: IO ()
main = do
    let cases = ["1.2.3.4", "192.168.0.10", "10.0.0.1", "255.0.0.1", "0.0.0.0"]
        failures = filter (not . registerAKeepsOctetOrder) cases
    mapM_ (\c -> putStrLn $ "FAIL: octet order not kept for " <> c) failures
    putStrLn $ "OK: " <> show (length cases - length failures) <> "/" <> show (length cases) <> " IPv4 conversions keep their octet order"
    let transportFailures = [name | (name, ok) <- transportChecks, not ok]
    mapM_ (\name -> putStrLn $ "FAIL: " <> name) transportFailures
    putStrLn $ "OK: " <> show (length transportChecks - length transportFailures) <> "/" <> show (length transportChecks) <> " transport checks"
    middlewareOk <- runChecks "middleware" middlewareChecks
    rateLimitOk <- runChecks "rate limit" rateLimitChecks
    serverOk <- runChecks "server" serverChecks
    sourcesOk <- runChecks "record source" sourcesChecks
    recordStoreOk <- runChecks "record store" recordStoreChecks
    authorizationOk <- runChecks "authorization" authorizationChecks
    registrationOk <- runChecks "registration" registrationChecks
    challengeOk <- runChecks "challenge zone" challengeChecks
    acmeOk <- either (\why -> putStrLn ("SKIPPED: ACME checks: " <> why) >> pure True) (runChecks "ACME") =<< acmeChecks
    unless (null failures && null transportFailures && middlewareOk && rateLimitOk && serverOk && sourcesOk && recordStoreOk && authorizationOk && registrationOk && challengeOk && acmeOk) exitFailure
  where
    runChecks :: String -> [(String, IO Bool)] -> IO Bool
    runChecks kind checks = do
        results <- traverse runCheck checks
        putStrLn $ "OK: " <> show (length $ filter id results) <> "/" <> show (length results) <> " " <> kind <> " checks"
        pure $ and results

    runCheck :: (String, IO Bool) -> IO Bool
    runCheck (name, check) = do
        result <- try check :: IO (Either SomeException Bool)
        case result of
            Right True -> pure True
            Right False -> putStrLn ("FAIL: " <> name) >> pure False
            Left err -> putStrLn ("FAIL: " <> name <> ": " <> show err) >> pure False
