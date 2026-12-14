{-# LANGUAGE OverloadedStrings #-}

{- | What depends on the transport a DNS message travels over: the size a
response may have, truncation, EDNS echo and the two-byte length framing of
DNS over TCP (RFC 1035 4.2.2, RFC 7766).
-}
module MicroDNS.Transport (
    Transport (..),
    transportLabel,
    udpPayloadLimit,
    tcpPayloadLimit,
    withEDNS,
    fitResponse,
    truncateResponse,
    frame,
    frameLength,
) where

import Data.Bits (shiftL, shiftR, (.&.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as ByteString
import Data.Text (Text)
import Data.Word (Word16)
import qualified Network.DNS as DNS

data Transport = UDP | TCP
    deriving (Show, Eq, Ord)

-- | The value of the @transport@ label on counters.
transportLabel :: Transport -> Text
transportLabel UDP = "udp"
transportLabel TCP = "tcp"

{- | The largest UDP response a query lets us send: 512 bytes without EDNS,
else the size the client advertises, at least 512 and at most 1232 (the
size we advertise back, as DNS flag day 2020 recommends).
-}
udpPayloadLimit :: DNS.DNSMessage -> Int
udpPayloadLimit query =
    case DNS.ednsHeader query of
        DNS.EDNSheader edns ->
            fromIntegral $ max DNS.minUdpSize $ min ourUdpSize $ DNS.ednsUdpSize edns
        _ -> fromIntegral DNS.minUdpSize

-- | The largest message the two-byte length prefix of DNS over TCP can carry.
tcpPayloadLimit :: Int
tcpPayloadLimit = 65535

ourUdpSize :: Word16
ourUdpSize = DNS.ednsUdpSize DNS.defaultEDNS

{- | A response to an EDNS query carries an OPT record of its own (RFC 6891
7), advertising our UDP payload size. A response that already has one is
kept as is.
-}
withEDNS :: DNS.DNSMessage -> DNS.DNSMessage -> DNS.DNSMessage
withEDNS query resp =
    case (DNS.ednsHeader query, DNS.ednsHeader resp) of
        (DNS.EDNSheader _, DNS.NoEDNS) -> resp{DNS.ednsHeader = DNS.EDNSheader DNS.defaultEDNS}
        _ -> resp

{- | Encodes a response to fit in a number of bytes: as is when it fits,
else truncated (see 'truncateResponse'). The flag says whether it was
truncated.
-}
fitResponse :: Int -> DNS.DNSMessage -> (Bool, ByteString)
fitResponse limit resp
    | ByteString.length full <= limit = (False, full)
    | otherwise = (True, DNS.encode $ truncateResponse resp)
  where
    full = DNS.encode resp

{- | The response with the TC bit set and its answer, authority and
additional sections dropped, so that the client retries over TCP. The
question and the OPT record stay.
-}
truncateResponse :: DNS.DNSMessage -> DNS.DNSMessage
truncateResponse resp =
    resp
        { DNS.header = hdr{DNS.flags = (DNS.flags hdr){DNS.trunCation = True}}
        , DNS.answer = []
        , DNS.authority = []
        , DNS.additional = []
        }
  where
    hdr = DNS.header resp

-- | Prefixes a message with its length on two bytes, network order.
frame :: ByteString -> ByteString
frame bs =
    ByteString.pack [fromIntegral (n `shiftR` 8), fromIntegral (n .&. 0xff)] <> bs
  where
    n = ByteString.length bs

-- | Reads a two-byte length prefix; 'Nothing' unless given exactly two bytes.
frameLength :: ByteString -> Maybe Int
frameLength bs =
    case ByteString.unpack bs of
        [hi, lo] -> Just $ (fromIntegral hi `shiftL` 8) + fromIntegral lo
        _ -> Nothing
