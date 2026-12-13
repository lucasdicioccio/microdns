module Main (main) where

import Control.Monad (unless)
import qualified Data.IP as IP
import qualified Data.Text as Text
import qualified Net.IPv4 as IPv4
import System.Exit (exitFailure)

import MicroDNS.IPAddress (ipv4ToIP)

-- | POST /register/a parses the address with 'IPv4.decode' then stores
-- 'ipv4ToIP' of it: the stored record must read back as the given address.
registerAKeepsOctetOrder :: String -> Bool
registerAKeepsOctetOrder txt =
    case IPv4.decode (Text.pack txt) of
        Nothing -> False
        Just ip -> ipv4ToIP ip == IP.IPv4 (read txt)

main :: IO ()
main = do
    let cases = ["1.2.3.4", "192.168.0.10", "10.0.0.1", "255.0.0.1", "0.0.0.0"]
        failures = filter (not . registerAKeepsOctetOrder) cases
    mapM_ (\c -> putStrLn $ "FAIL: octet order not kept for " <> c) failures
    unless (null failures) exitFailure
    putStrLn $ "OK: " <> show (length cases) <> " IPv4 conversions keep their octet order"
