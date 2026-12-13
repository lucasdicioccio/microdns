-- | Conversions between the address types of the @ip@ package (used to parse
-- addresses given over HTTP) and of the @iproute@ package (used by @dns@).
module MicroDNS.IPAddress (
    ipv4ToIP,
) where

import qualified Data.IP as IP
import qualified Net.IPv4 as IPv4

{- | Converts an @ip@ IPv4 into an @iproute@ IP, keeping the octet order.

'IPv4.getIPv4' is the address as a number (1.2.3.4 is 0x01020304) whereas
'IP.fromHostAddress' expects a 'Network.Socket.HostAddress', which is in
network byte order: mixing the two reverses the octets on little-endian hosts.
-}
ipv4ToIP :: IPv4.IPv4 -> IP.IP
ipv4ToIP ip =
    let (a, b, c, d) = IPv4.toOctets ip
     in IP.IPv4 $ IP.toIPv4 $ map fromIntegral [a, b, c, d]
