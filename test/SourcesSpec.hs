{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

{- | What the microdns executable answers when its two sources of records, the
zone file and the dynamic registrations, meet in one question: names, CNAME
targets, wildcards, NXDOMAIN and SOA/NS are worked out over both together.
-}
module SourcesSpec (sourcesChecks) where

import qualified Crypto.Hash.SHA256 as SHA256
import Data.ByteString (ByteString)
import qualified Data.ByteString as ByteString
import qualified Data.ByteString.Base16 as Base16
import qualified Data.IP as IP
import qualified Network.DNS as DNS
import Network.Socket
import Network.Socket.ByteString (recv, sendAll)
import System.Timeout (timeout)

import ServerSpec

sourcesChecks :: [(String, IO Bool)]
sourcesChecks =
    [ ("answers across the zone file and the dynamic registrations", acrossSources)
    ]

-- | A question and what it must get: response code, answers, authority.
type Expected = ((DNS.Domain, DNS.TYPE), (DNS.RCODE, [Record], [Record]))

type Record = (DNS.Domain, DNS.RData)

zone :: [String]
zone =
    [ "SOA @ ns1.example.com. contact.example.com."
    , "NS @ ns1.example.com."
    , "A both.example.com. 192.0.2.1"
    , "CNAME alias.example.com. host.example.com."
    , "CNAME dangling.example.com. nowhere.example.com."
    , "A *.wild.example.com. 192.0.2.2"
    , "A fixed.dynwild.example.com. 192.0.2.3"
    , "microdns:apex other.example."
    , "A www.other.example. 192.0.2.4"
    ]

-- | Leaf, address and apex of each A record registered over HTTP, in order.
registered :: [(ByteString, ByteString, ByteString)]
registered =
    [ ("host", "198.51.100.1", "example.com.")
    , ("both", "198.51.100.2", "example.com.")
    , ("exact.wild", "198.51.100.3", "example.com.")
    , ("a.deep.wild", "198.51.100.4", "example.com.")
    , ("*.dynwild", "198.51.100.5", "example.com.")
    , ("dyn", "198.51.100.6", "other.example.")
    , ("www", "198.51.100.7", "outside.example.")
    ]

expected :: [Expected]
expected =
    [ -- one source owns the name
      (("host.example.com.", DNS.A), (DNS.NoErr, [("host.example.com.", a 198 51 100 1)], []))
    , (("www.other.example.", DNS.A), (DNS.NoErr, [("www.other.example.", a 192 0 2 4)], []))
    , -- both own it: the registration first, then the zone file
      (("both.example.com.", DNS.A), (DNS.NoErr, [("both.example.com.", a 198 51 100 2), ("both.example.com.", a 192 0 2 1)], []))
    , -- a CNAME of the zone file leads to a registration
        ( ("alias.example.com.", DNS.A)
        , (DNS.NoErr, [("alias.example.com.", DNS.RD_CNAME "host.example.com."), ("host.example.com.", a 198 51 100 1)], [])
        )
    , (("dangling.example.com.", DNS.A), (DNS.NoErr, [("dangling.example.com.", DNS.RD_CNAME "nowhere.example.com.")], []))
    , -- a registration, or a name above one, hides the zone file's wildcard
      (("any.wild.example.com.", DNS.A), (DNS.NoErr, [("any.wild.example.com.", a 192 0 2 2)], []))
    , (("exact.wild.example.com.", DNS.A), (DNS.NoErr, [("exact.wild.example.com.", a 198 51 100 3)], []))
    , (("exact.wild.example.com.", DNS.TXT), (DNS.NoErr, [], [soa]))
    , (("deep.wild.example.com.", DNS.A), (DNS.NoErr, [], [soa]))
    , (("other.deep.wild.example.com.", DNS.A), (DNS.NameErr, [], [soa]))
    , -- and the zone file's names hide a registered wildcard
      (("any.dynwild.example.com.", DNS.A), (DNS.NoErr, [("any.dynwild.example.com.", a 198 51 100 5)], []))
    , (("fixed.dynwild.example.com.", DNS.A), (DNS.NoErr, [("fixed.dynwild.example.com.", a 192 0 2 3)], []))
    , (("fixed.dynwild.example.com.", DNS.AAAA), (DNS.NoErr, [], [soa]))
    , -- negative answers carry the zone file's SOA for registered names too
      (("host.example.com.", DNS.AAAA), (DNS.NoErr, [], [soa]))
    , (("nowhere.example.com.", DNS.A), (DNS.NameErr, [], [soa]))
    , -- SOA and NS: the zone file's, or synthesised for a second apex
      (("example.com.", DNS.SOA), (DNS.NoErr, [soa], []))
    , (("example.com.", DNS.NS), (DNS.NoErr, [("example.com.", DNS.RD_NS "ns1.example.com.")], []))
    , (("other.example.", DNS.NS), (DNS.NoErr, [("other.example.", DNS.RD_NS "other.example.")], []))
    , (("dyn.other.example.", DNS.TXT), (DNS.NoErr, [], [otherSoa]))
    , (("nowhere.other.example.", DNS.A), (DNS.NameErr, [], [otherSoa]))
    , -- outside every zone
      (("www.outside.example.", DNS.A), (DNS.NoErr, [("www.outside.example.", a 198 51 100 7)], []))
    , (("nowhere.outside.example.", DNS.A), (DNS.NoErr, [], []))
    ]
  where
    a :: Int -> Int -> Int -> Int -> DNS.RData
    a w x y z = DNS.RD_A $ IP.toIPv4 [w, x, y, z]

    -- the DNS library reads a contact mailbox back with an @
    soa, otherSoa :: Record
    soa = ("example.com.", DNS.RD_SOA "ns1.example.com." "contact@example.com." 1 3600 600 86400 300)
    otherSoa = ("other.example.", DNS.RD_SOA "other.example." "hostmaster@other.example." 1 3600 600 86400 300)

acrossSources :: IO Bool
acrossSources = do
    port <- freePort
    webPort <- freePort
    withMicrodnsZone zone webPort port [] $ \mdns -> do
        _ <- untilAnswer mdns $ askUDP loopback port "example.com." DNS.SOA
        statuses <- traverse (untilJust mdns . register webPort) registered
        mismatches <- concat <$> traverse (check port) expected
        mapM_ putStrLn mismatches
        pure $ all (== Just "HTTP/1.1 200") statuses && null mismatches
  where
    check :: PortNumber -> Expected -> IO [String]
    check port ((name, qtype), wanted) = do
        got <- fmap summary <$> askUDP loopback port name qtype
        pure
            [ show name <> " " <> show qtype <> ": wanted " <> show wanted <> ", got " <> show got
            | got /= Just wanted
            ]

    summary :: DNS.DNSMessage -> (DNS.RCODE, [Record], [Record])
    summary m = (DNS.rcode $ DNS.flags $ DNS.header m, map record $ DNS.answer m, map record $ DNS.authority m)

    record :: DNS.ResourceRecord -> Record
    record rr = (DNS.rrname rr, DNS.rdata rr)

{- | Registers an A record with the secret of 'withMicrodnsZone'; the start of
the HTTP status line, or 'Nothing' when nothing answers.
-}
register :: PortNumber -> (ByteString, ByteString, ByteString) -> IO (Maybe ByteString)
register webPort (leaf, address, apex) =
    timeout 1_000_000 $ withSocket Stream $ \skt -> do
        connect skt $ SockAddrInet webPort loopback
        sendAll skt $
            mconcat
                [ "POST /register/a/" <> leaf <> "/" <> address <> "?apex=" <> apex <> " HTTP/1.1\r\n"
                , "Host: localhost\r\nConnection: close\r\nContent-Length: 0\r\n"
                , "x-microdns-hmac: " <> Base16.encode (SHA256.hmac "unsafe" (apex <> leaf)) <> "\r\n\r\n"
                ]
        ByteString.take 12 <$> recv skt 4096
