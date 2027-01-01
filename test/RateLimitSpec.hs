{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

{- | "MicroDNS.RateLimit" with a clock that only moves when told to, then the
executable with the limiter off and on.
-}
module RateLimitSpec (rateLimitChecks) where

import Control.Concurrent.Async (mapConcurrently)
import Control.Monad (replicateM, replicateM_)
import qualified Data.ByteString as ByteString
import Data.Either (isLeft, isRight)
import Data.IORef (modifyIORef', newIORef, readIORef)
import Data.List (isInfixOf)
import Data.Maybe (isJust)
import Data.Word (Word64, Word8)
import qualified Network.DNS as DNS
import Network.Socket
import Network.Socket.ByteString (recv, sendAllTo)
import System.Exit (ExitCode (..))
import System.Timeout (timeout)

import MicroDNS.DAI
import MicroDNS.RateLimit
import RegistrationSpec (http)
import ServerSpec hiding (serverChecks)

rateLimitChecks :: [(String, IO Bool)]
rateLimitChecks = tokens <> prefixes <> bounds <> middleware <> settingsChecks <> executable

-- | Two queries per second, three at once.
slow :: RateLimitSettings
slow = (defaultRateLimitSettings 2){rateLimitBurst = 3}

-- | A limiter, and how to let milliseconds pass.
withLimiter :: RateLimitSettings -> (RateLimiter -> (Word64 -> IO ()) -> IO a) -> IO a
withLimiter settings act = do
    clock <- newIORef 0
    limiter <- newRateLimiterWithClock (readIORef clock) settings
    act limiter $ \ms -> modifyIORef' clock (+ ms * 1_000_000)

v4 :: (Word8, Word8, Word8, Word8) -> SockAddr
v4 = SockAddrInet 5353 . tupleToHostAddress

v6 :: HostAddress6 -> SockAddr
v6 addr = SockAddrInet6 5353 0 addr 0

resolver :: SockAddr
resolver = v4 (192, 0, 2, 1)

-- | How many of n queries sent now are admitted.
admittedOf :: Int -> RateLimiter -> SockAddr -> IO Int
admittedOf n limiter addr = length . filter id <$> replicateM n (admitAddr limiter addr)

tokens :: [(String, IO Bool)]
tokens =
    [ ("a burst, then nothing while the clock stands still", withLimiter slow $ \l _ -> (== 3) <$> admittedOf 10 l resolver)
    ,
        ( "the bucket refills at the rate, not before"
        , withLimiter slow $ \l wait -> do
            _ <- admittedOf 10 l resolver
            early <- wait 499 >> admittedOf 10 l resolver
            onTime <- wait 1 >> admittedOf 10 l resolver
            twoMore <- wait 1000 >> admittedOf 10 l resolver
            pure $ (early, onTime, twoMore) == (0, 1, 2)
        )
    ,
        ( "the bucket holds no more than the burst"
        , withLimiter slow $ \l wait -> do
            _ <- admittedOf 10 l resolver
            (== 3) <$> (wait 3_600_000 >> admittedOf 10 l resolver)
        )
    ,
        ( "a prefix always over the limit still gets its rate"
        , withLimiter slow $ \l wait -> do
            _ <- admittedOf 10 l resolver
            (== 20) . sum <$> replicateM 1000 (wait 10 >> admittedOf 5 l resolver)
        )
    ,
        ( "a clock reading a little in the past is harmless"
        , do
            clock <- newIORef 10_000_000_000
            l <- newRateLimiterWithClock (readIORef clock) slow
            first <- admittedOf 10 l resolver
            modifyIORef' clock (subtract 1_000_000)
            (\late -> (first, late) == (3, 0)) <$> admittedOf 10 l resolver
        )
    ,
        ( "concurrent queries share the tokens exactly"
        , withLimiter slow{rateLimitBurst = 1000} $ \l _ ->
            (== 1000) . sum <$> mapConcurrently (const $ admittedOf 500 l resolver) [1 :: Int .. 8]
        )
    , ("on the system clock: a burst", do l <- newRateLimiter slow{rateLimitPerSecond = 1}; (`elem` [3, 4]) <$> admittedOf 100 l resolver)
    ]

prefixes :: [(String, IO Bool)]
prefixes =
    [ ("IPv4: one bucket per /24", sameBucket slow resolver $ v4 (192, 0, 2, 254))
    , ("IPv4: another /24 has its own", not <$> sameBucket slow resolver (v4 (192, 0, 3, 1)))
    , ("IPv4: another length", sameBucket slow{rateLimitIPv4Prefix = 23} resolver $ v4 (192, 0, 3, 1))
    , ("IPv4: /32 is one address", not <$> sameBucket slow{rateLimitIPv4Prefix = 32} resolver (v4 (192, 0, 2, 2)))
    , ("IPv6: one bucket per /56", sameBucket slow (v6 (0x20010db8, 0x000000aa, 1, 1)) $ v6 (0x20010db8, 0x000000ff, 2, 2))
    , ("IPv6: another /56 has its own", not <$> sameBucket slow (v6 (0x20010db8, 0x000000aa, 1, 1)) (v6 (0x20010db8, 0x000001aa, 1, 1)))
    , ("IPv6: /72, same", sameBucket slow{rateLimitIPv6Prefix = 72} (v6 (1, 2, 0xaa000001, 1)) $ v6 (1, 2, 0xaaffffff, 2))
    , ("IPv6: /72, other", not <$> sameBucket slow{rateLimitIPv6Prefix = 72} (v6 (1, 2, 0xaa000001, 1)) (v6 (1, 2, 0xab000001, 1)))
    , ("IPv6: /128 is one address", not <$> sameBucket slow{rateLimitIPv6Prefix = 128} (v6 (1, 2, 3, 4)) (v6 (1, 2, 3, 5)))
    , ("IPv4-mapped IPv6: the bucket of the IPv4 /24", sameBucket slow resolver $ v6 (0, 0, 0xffff, 0xc00002fe))
    , ("IPv4-mapped IPv6: another /24 has its own", not <$> sameBucket slow (v6 (0, 0, 0xffff, 0xc0000201)) (v6 (0, 0, 0xffff, 0xc0000301)))
    , ("an address that is not an IP is not limited", withLimiter slow $ \l _ -> (== 10) <$> admittedOf 10 l (SockAddrUnix "x"))
    ]
  where
    -- whether using up the bucket of one address leaves nothing to the other
    sameBucket settings a b = withLimiter settings $ \l _ -> admittedOf 10 l a >> (== 0) <$> admittedOf 1 l b

bounds :: [(String, IO Bool)]
bounds =
    [
        ( "a flood of spoofed prefixes does not grow the table, nor keep a new source out"
        , withLimiter small $ \l _ -> do
            mapM_ (admitAddr l) $ spoofed 5000
            size <- trackedPrefixes l
            newcomer <- admittedOf 10 l resolver
            (\after -> (size, newcomer, after) == (100, 3, 100)) <$> trackedPrefixes l
        )
    ,
        ( "a full table forgets the prefix seen least recently, whose bucket is full again"
        , withLimiter small $ \l _ -> do
            _ <- admittedOf 10 l resolver
            mapM_ (admitAddr l) $ spoofed 99
            kept <- admitAddr l resolver
            mapM_ (admitAddr l) $ spoofed 100
            (\forgotten -> (kept, forgotten) == (False, 3)) <$> admittedOf 10 l resolver
        )
    ,
        ( "a prefix that keeps sending stays limited during a flood"
        , withLimiter small $ \l _ -> do
            _ <- admittedOf 10 l resolver
            not . or <$> traverse (\addr -> admitAddr l addr >> admitAddr l resolver) (spoofed 5000)
        )
    ]
  where
    small = slow{rateLimitMaxPrefixes = 100}
    spoofed n = take n [v4 (10, a, b, 1) | a <- [0 ..], b <- [0 ..]]

middleware :: [(String, IO Bool)]
middleware =
    [
        ( "limitRate: ignores UDP over the limit, with its reason, without running the handler"
        , withLimiter slow $ \l _ -> do
            (runs, rsps) <- run l $ replicate 5 UDP
            pure $ runs == 3 && rsps == replicate 3 "declined" <> replicate 2 "rate-limited"
        )
    ,
        ( "limitRate: TCP is not limited, and takes nothing from UDP"
        , withLimiter slow $ \l _ -> do
            (overTCP, _) <- run l $ replicate 10 TCP
            (overUDP, _) <- run l $ replicate 10 UDP
            (afterwards, _) <- run l $ replicate 10 TCP
            pure $ (overTCP, overUDP, afterwards) == (10, 3, 10)
        )
    ]
  where
    run l transports = do
        runs <- newIORef (0 :: Int)
        rsps <- newIORef []
        let handler _ respond = modifyIORef' runs (+ 1) >> respond Decline
            inShort rsp = case rsp of
                Ignore reason -> reason
                Decline -> "declined"
                RespondMessage _ -> "message"
        mapM_ (\t -> limitRate l handler (newRequest resolver t DNS.defaultQuery) $ \rsp -> modifyIORef' rsps (<> [inShort rsp])) transports
        (,) <$> readIORef runs <*> readIORef rsps

settingsChecks :: [(String, IO Bool)]
settingsChecks =
    [ ("the defaults are valid, from the lowest to the highest rate", pure $ all (isRight . checkRateLimitSettings . defaultRateLimitSettings) [1, 1_000_000])
    ,
        ( "values out of range are refused"
        , pure $
            all
                (isLeft . checkRateLimitSettings)
                [ defaultRateLimitSettings 0
                , defaultRateLimitSettings (-1)
                , defaultRateLimitSettings 1_000_001
                , slow{rateLimitBurst = 0}
                , slow{rateLimitIPv4Prefix = 0}
                , slow{rateLimitIPv4Prefix = 33}
                , slow{rateLimitIPv6Prefix = 129}
                , slow{rateLimitMaxPrefixes = 0}
                ]
        )
    , ("--dnsRateLimit 0 stops the start", stops ["--dnsRateLimit", "0"] "queries per second must be from 1 to 1000000, not 0")
    , ("--dnsRateLimitIPv4Prefix 33 stops the start", stops ["--dnsRateLimit", "5", "--dnsRateLimitIPv4Prefix", "33"] "IPv4 prefix length must be from 1 to 32, not 33")
    , ("--dnsRateLimitBurst without --dnsRateLimit stops the start", stops ["--dnsRateLimitBurst", "5"] "need --dnsRateLimit")
    ]
  where
    stops flags message = do
        port <- freePort
        (code, output) <- runToExit port flags
        pure $ case code of
            Just (ExitFailure _) -> message `isInfixOf` output
            _ -> False

{- | DNS over TCP, which is not limited, says when microdns is up, and that it
still answers.
-}
executable :: [(String, IO Bool)]
executable =
    [
        ( "microdns without --dnsRateLimit answers every query"
        , running [] $ \port metrics -> do
            answered <- burst port (127, 0, 0, 1) 30
            ignores <- ("dns_ignores{" `ByteString.isInfixOf`) <$> metrics
            pure $ answered == 30 && not ignores
        )
    ,
        ( "microdns with --dnsRateLimit drops what is over, per prefix, and counts it"
        , running ["--dnsRateLimit", "1", "--dnsRateLimitBurst", "5"] $ \port metrics -> do
            answered <- burst port (127, 0, 0, 1) 30
            otherPrefix <- burst port (127, 0, 1, 1) 1
            overTCP <- isJust <$> askTCP loopback port "example.com." DNS.A
            ignores <- ("dns_ignores{reason=\"rate-limited\"}" `ByteString.isInfixOf`) <$> metrics
            -- a slow machine may see a token or two come back
            pure $ answered >= 5 && answered <= 8 && otherPrefix == 1 && overTCP && ignores
        )
    ]
  where
    running flags act = do
        port <- freePort
        webPort <- freePort
        withMicrodnsZone ["A example.com. 1.2.3.4"] webPort port ("--dnsTcp" : flags) $ \mdns -> do
            up <- untilAnswer mdns (askTCP loopback port "example.com." DNS.A)
            ok <- act port $ maybe "" snd <$> http webPort "GET" "/metrics" []
            pure $ isJust up && ok

    -- sends n queries at once from an address, and counts the answers
    burst :: PortNumber -> (Word8, Word8, Word8, Word8) -> Int -> IO Int
    burst port from n = withSocket Datagram $ \skt -> do
        bind skt $ SockAddrInet 0 $ tupleToHostAddress from
        replicateM_ n $ sendAllTo skt query $ SockAddrInet port loopback
        let count k = timeout 500_000 (recv skt 4096) >>= maybe (pure k) (const $ count $ k + 1)
        count 0

    query = DNS.encode $ DNS.makeQuery 42 (DNS.Question "example.com." DNS.A) mempty
