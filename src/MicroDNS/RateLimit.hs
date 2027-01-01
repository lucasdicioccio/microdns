{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

{- | Limits the queries of each source prefix, with a token bucket per prefix.

The source address of a UDP query is easily spoofed, so the table of buckets
is bounded and made to fail open: when it is full, a new prefix takes the place
of the one seen least recently, whose bucket is forgotten (and is full again if
it comes back). So a flood from many prefixes can make the limiter forget, but
can neither grow the table nor keep a new source out of it.

What it cannot do is tell a prefix from someone who spoofs it: whoever sends
queries in the name of a prefix uses up the allowance of that prefix.
-}
module MicroDNS.RateLimit (
    -- * settings
    RateLimitSettings (..),
    defaultRateLimitSettings,
    checkRateLimitSettings,

    -- * limiter
    RateLimiter,
    newRateLimiter,
    newRateLimiterWithClock,
    admitAddr,
    trackedPrefixes,

    -- * middleware
    limitRate,
    rateLimited,
) where

import Control.Monad (unless)
import Data.Bits (complement, shiftL, shiftR, (.&.), (.|.))
import Data.Foldable (traverse_)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef)
import qualified Data.IntMap.Strict as IntMap
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import GHC.Clock (getMonotonicTimeNSec)
import Network.Socket (SockAddr (..), hostAddressToTuple)

import MicroDNS.DAI

data RateLimitSettings = RateLimitSettings
    { rateLimitPerSecond :: !Int
    -- ^ queries per second a prefix may send in the long run
    , rateLimitBurst :: !Int
    -- ^ queries a prefix may send at once, after a quiet time
    , rateLimitIPv4Prefix :: !Int
    -- ^ bits of an IPv4 address that make its prefix
    , rateLimitIPv6Prefix :: !Int
    -- ^ bits of an IPv6 address that make its prefix
    , rateLimitMaxPrefixes :: !Int
    -- ^ buckets kept at once
    }
    deriving (Show, Eq)

{- | For a number of queries per second: bursts of five seconds' worth, a bucket
per IPv4 /24 and per IPv6 /56, 10000 buckets.
-}
defaultRateLimitSettings :: Int -> RateLimitSettings
defaultRateLimitSettings perSecond =
    RateLimitSettings
        { rateLimitPerSecond = perSecond
        , rateLimitBurst = 5 * perSecond
        , rateLimitIPv4Prefix = 24
        , rateLimitIPv6Prefix = 56
        , rateLimitMaxPrefixes = 10_000
        }

-- | The first setting out of its range, in words.
checkRateLimitSettings :: RateLimitSettings -> Either String ()
checkRateLimitSettings settings =
    traverse_
        check
        [ ("queries per second", rateLimitPerSecond settings, 1_000_000)
        , ("burst", rateLimitBurst settings, 10_000_000)
        , ("IPv4 prefix length", rateLimitIPv4Prefix settings, 32)
        , ("IPv6 prefix length", rateLimitIPv6Prefix settings, 128)
        , ("number of prefixes", rateLimitMaxPrefixes settings, 10_000_000)
        ]
  where
    check :: (String, Int, Int) -> Either String ()
    check (what, value, highest) =
        unless (value >= 1 && value <= highest) $
            Left $
                "the " <> what <> " must be from 1 to " <> show highest <> ", not " <> show value

-- | A source address without its host bits.
data Prefix
    = PrefixV4 !Word64
    | PrefixV6 !Word64 !Word64
    deriving (Eq, Ord)

{- | A token bucket as the time, in nanoseconds, when it is full again. Each
query moves it one interval later, and is refused when that is more than the
burst ahead of now.
-}
data Bucket = Bucket
    { fullAt :: !Word64
    , lastUse :: !Int
    -- ^ its key in 'byLastUse'
    }

data Table = Table
    { buckets :: !(Map.Map Prefix Bucket)
    , byLastUse :: !(IntMap.IntMap Prefix)
    -- ^ the same prefixes, the least recently seen first
    , nextUse :: !Int
    }

data RateLimiter = RateLimiter
    { limiterSettings :: !RateLimitSettings
    , limiterClock :: !(IO Word64)
    , limiterTable :: !(IORef Table)
    }

-- | On the system's monotonic clock. Throws when the settings are invalid.
newRateLimiter :: RateLimitSettings -> IO RateLimiter
newRateLimiter = newRateLimiterWithClock getMonotonicTimeNSec

-- | With a clock that gives nanoseconds, for tests.
newRateLimiterWithClock :: IO Word64 -> RateLimitSettings -> IO RateLimiter
newRateLimiterWithClock clock settings = do
    either (ioError . userError . ("invalid rate limit: " <>)) pure $ checkRateLimitSettings settings
    RateLimiter settings clock <$> newIORef (Table Map.empty IntMap.empty 0)

-- | How many prefixes have a bucket, at most 'rateLimitMaxPrefixes'.
trackedPrefixes :: RateLimiter -> IO Int
trackedPrefixes limiter = Map.size . buckets <$> readIORef (limiterTable limiter)

{- | Takes a token from the bucket of the address; 'False' when there is none
left. Atomic, so that concurrent queries never share a token. An address that
is not an IP is always admitted.
-}
admitAddr :: RateLimiter -> SockAddr -> IO Bool
admitAddr limiter addr =
    case prefixOf (limiterSettings limiter) addr of
        Nothing -> pure True
        Just prefix -> do
            now <- limiterClock limiter
            atomicModifyIORef' (limiterTable limiter) $ takeToken (limiterSettings limiter) now prefix

{- | A refused query takes nothing, so a prefix always over the limit still gets
its queries per second; it counts as a use, so its bucket is not forgotten.
-}
takeToken :: RateLimitSettings -> Word64 -> Prefix -> Table -> (Table, Bool)
takeToken settings now prefix table = (table', admitted)
  where
    interval, ahead :: Word64
    interval = 1_000_000_000 `div` fromIntegral (rateLimitPerSecond settings)
    ahead = interval * fromIntegral (rateLimitBurst settings)

    known :: Maybe Bucket
    known = Map.lookup prefix $ buckets table

    -- concurrent queries may come here with a time a little in the past
    start, afterwards :: Word64
    start = maybe now (max now . fullAt) known
    afterwards = start + interval

    admitted :: Bool
    admitted = afterwards <= now + ahead

    room :: Table
    room = case known of
        Just bucket -> table{byLastUse = IntMap.delete (lastUse bucket) $ byLastUse table}
        Nothing
            | Map.size (buckets table) >= rateLimitMaxPrefixes settings -> forgetOldest table
            | otherwise -> table

    table' :: Table
    table' =
        Table
            { buckets = Map.insert prefix (Bucket (if admitted then afterwards else start) (nextUse table)) $ buckets room
            , byLastUse = IntMap.insert (nextUse table) prefix $ byLastUse room
            , nextUse = nextUse table + 1
            }

forgetOldest :: Table -> Table
forgetOldest table =
    case IntMap.minView $ byLastUse table of
        Nothing -> table
        Just (oldest, others) -> table{buckets = Map.delete oldest $ buckets table, byLastUse = others}

-- | An IPv4-mapped IPv6 address (@::ffff:192.0.2.1@) is the IPv4 address.
prefixOf :: RateLimitSettings -> SockAddr -> Maybe Prefix
prefixOf settings addr =
    case addr of
        SockAddrInet _ host ->
            let (a, b, c, d) = hostAddressToTuple host
             in Just $ v4 $ foldl (\acc byte -> acc `shiftL` 8 .|. fromIntegral byte) 0 [a, b, c, d]
        SockAddrInet6 _ _ (0, 0, 0xffff, w) _ -> Just $ v4 $ fromIntegral w
        SockAddrInet6 _ _ (w1, w2, w3, w4) _ ->
            Just $
                PrefixV6
                    (keep 64 (min 64 bits6) $ pair w1 w2)
                    (keep 64 (max 0 $ bits6 - 64) $ pair w3 w4)
        SockAddrUnix _ -> Nothing
  where
    bits6 = rateLimitIPv6Prefix settings
    v4 = PrefixV4 . keep 32 (rateLimitIPv4Prefix settings)
    pair hi lo = fromIntegral hi `shiftL` 32 .|. fromIntegral lo

    -- the first n bits of a number of the given width
    keep :: Int -> Int -> Word64 -> Word64
    keep width n x = x .&. complement ((maxBound `shiftR` n) `shiftR` (64 - width))

-- | The reason in @dns_ignores@ of the queries over the limit.
rateLimited :: Reason
rateLimited = "rate-limited"

{- | Ignores the UDP queries over the limit, before the handler. Queries over
TCP are not limited, nor counted against the prefix: the handshake proves their
source, which the server limits by its number of connections.
-}
limitRate :: RateLimiter -> Middleware
limitRate limiter handler req respond =
    case requestTransport req of
        TCP -> handler req respond
        UDP -> do
            admitted <- admitAddr limiter $ requestAddr req
            if admitted
                then handler req respond
                else respond $ Ignore rateLimited
