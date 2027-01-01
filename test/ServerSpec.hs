{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

{- | Runs the microdns executable on unprivileged ports, next to another
server holding the DNS port on 127.0.0.1 as BIND does on 127.0.0.1:53.
Queries go to 127.0.0.2, which a socket on every address also serves (Linux
answers on the whole of 127.0.0.0/8).
-}
module ServerSpec (
    serverChecks,

    -- * running microdns
    withMicrodnsZone,
    withMicrodnsAuth,
    runToExit,
    writeSecret,
    freePort,

    -- * asking it
    loopback,
    untilAnswer,
    untilJust,
    askUDP,
    askTCP,
    withSocket,
    askOnTCP,
) where

import Control.Concurrent (threadDelay)
import Control.Exception (IOException, bracket, try)
import Data.ByteString (ByteString)
import qualified Data.ByteString as ByteString
import Data.List (isInfixOf)
import qualified Network.DNS as DNS
import Network.Socket
import Network.Socket.ByteString (recv, sendAll, sendAllTo)
import System.Exit (ExitCode (..))
import System.IO (IOMode (..), withFile)
import System.IO.Temp (withSystemTempDirectory)
import System.Process
import System.Timeout (timeout)

import MicroDNS.Transport (frame, frameLength)

-- | Each check with its name; a check that throws fails.
serverChecks :: [(String, IO Bool)]
serverChecks =
    [
        ( "default flags: starts and answers over UDP next to a server on loopback UDP and TCP"
        , withOtherServer $ \port ->
            withMicrodns port [] $ \mdns ->
                answers 1 <$> untilAnswer mdns (askUDP other port "example.com." DNS.A)
        )
    ,
        ( "default flags: no TCP socket on the DNS port"
        , do
            port <- freePort
            withMicrodns port [] $ \mdns -> do
                up <- answers 1 <$> untilAnswer mdns (askUDP loopback port "example.com." DNS.A)
                refused <- not <$> accepts loopback port
                -- without SO_REUSEADDR: fails if anything listens, on any address
                nothingListens <- canBindTCP port
                pure $ up && refused && nothingListens
        )
    ,
        ( "--dnsTcp: an answer truncated over UDP comes whole over TCP"
        , do
            port <- freePort
            withMicrodns port ["--dnsTcp"] $ \mdns -> do
                overUDP <- untilAnswer mdns (askUDP loopback port "big.example.com." DNS.TXT)
                overTCP <- askTCP loopback port "big.example.com." DNS.TXT
                pure $ maybe False truncated overUDP && answers 0 overUDP && answers 5 overTCP && not (maybe True truncated overTCP)
        )
    ,
        ( "--dnsTcp next to a server on loopback TCP: fails naming address, port, protocol and --dnsBindAddress"
        , withOtherServer $ \port -> do
            (code, output) <- runToExit port ["--dnsTcp"]
            pure $ failed code && all (`isInfixOf` output) ["TCP", "0.0.0.0:" <> show port, "Address already in use", "--dnsBindAddress"]
        )
    ,
        ( "--dnsTcp --dnsBindAddress: starts next to a server on loopback TCP"
        , withOtherServer $ \port ->
            withMicrodns port ["--dnsTcp", "--dnsBindAddress", "127.0.0.2"] $ \mdns -> do
                overUDP <- untilAnswer mdns (askUDP other port "example.com." DNS.A)
                overTCP <- askTCP other port "example.com." DNS.A
                pure $ answers 1 overUDP && answers 1 overTCP
        )
    ,
        ( "an answer that throws while it is encoded gets SERVFAIL, and microdns goes on over UDP and TCP"
        , do
            port <- freePort
            webPort <- freePort
            -- a name with an empty label cannot be encoded
            withMicrodnsZone ["A example.com. 1.2.3.4", "CNAME broken.example.com. a..example.com."] webPort port ["--dnsTcp"] $ \mdns -> do
                before <- untilAnswer mdns (askUDP loopback port "example.com." DNS.A)
                brokenUDP <- askUDP loopback port "broken.example.com." DNS.A
                afterUDP <- askUDP loopback port "example.com." DNS.A
                brokenTCP <- askTCP loopback port "broken.example.com." DNS.A
                afterTCP <- askTCP loopback port "example.com." DNS.A
                pure $ all (answers 1) [before, afterUDP, afterTCP] && all servfail [brokenUDP, brokenTCP]
        )
    , ("--dnsTcpIdleTimeout without --dnsTcp is refused", refusedWithoutTcp ["--dnsTcpIdleTimeout", "5"])
    , ("--dnsTcpMaxConnections without --dnsTcp is refused", refusedWithoutTcp ["--dnsTcpMaxConnections", "5"])
    ]
  where
    other :: HostAddress
    other = tupleToHostAddress (127, 0, 0, 2)

    answers :: Int -> Maybe DNS.DNSMessage -> Bool
    answers n = maybe False ((== n) . length . DNS.answer)

    servfail :: Maybe DNS.DNSMessage -> Bool
    servfail = maybe False ((== DNS.ServFail) . DNS.rcode . DNS.flags . DNS.header)

    truncated :: DNS.DNSMessage -> Bool
    truncated = DNS.trunCation . DNS.flags . DNS.header

    failed :: Maybe ExitCode -> Bool
    failed (Just (ExitFailure _)) = True
    failed _ = False

    refusedWithoutTcp :: [String] -> IO Bool
    refusedWithoutTcp flags = do
        port <- freePort
        (code, output) <- runToExit port flags
        pure $ failed code && "need --dnsTcp" `isInfixOf` output

loopback :: HostAddress
loopback = tupleToHostAddress (127, 0, 0, 1)

{- | Holds a port on 127.0.0.1 over UDP and TCP. SO_REUSEADDR is set as BIND
sets it: Linux lets a UDP wildcard socket next to it only when both have it.
-}
withOtherServer :: (PortNumber -> IO a) -> IO a
withOtherServer act =
    withSocket Stream $ \tcp -> do
        setSocketOption tcp ReuseAddr 1
        bind tcp $ SockAddrInet 0 address
        listen tcp 1
        port <- socketPort tcp
        withSocket Datagram $ \udp -> do
            setSocketOption udp ReuseAddr 1
            bind udp $ SockAddrInet port address
            act port
  where
    address = tupleToHostAddress (127, 0, 0, 1)

withSocket :: SocketType -> (Socket -> IO a) -> IO a
withSocket typ = bracket (socket AF_INET typ defaultProtocol) close

freePort :: IO PortNumber
freePort = withSocket Stream $ \skt -> do
    bind skt $ SockAddrInet 0 0
    socketPort skt

canBindTCP :: PortNumber -> IO Bool
canBindTCP port = succeeds $ withSocket Stream $ \skt -> bind skt $ SockAddrInet port 0

accepts :: HostAddress -> PortNumber -> IO Bool
accepts host port = succeeds $ withSocket Stream $ \skt -> connect skt $ SockAddrInet port host

succeeds :: IO () -> IO Bool
succeeds act = either (const False) (const True) <$> (try act :: IO (Either IOException ()))

-- | The command line for a DNS port and a web port, over a zone file's lines.
microdns :: FilePath -> [String] -> PortNumber -> PortNumber -> [String] -> IO CreateProcess
microdns dir zone webPort port flags = do
    writeFile (dir <> "/zone") $ unlines zone
    pure $
        proc "microdns" $
            ["plain", "--dnsPort", show port, "--dnsApex", "example.com."]
                <> ["--zoneFile", dir <> "/zone"]
                <> ["--webPort", show webPort, "--webBindAddress", "127.0.0.1"]
                <> flags

smallZone :: [String]
smallZone = "A example.com. 1.2.3.4" : ["TXT big.example.com. \"" <> replicate 200 c <> "\"" | c <- "abcde"]

withMicrodns :: PortNumber -> [String] -> (ProcessHandle -> IO a) -> IO a
withMicrodns port flags act = do
    webPort <- freePort
    withMicrodnsZone smallZone webPort port flags act

{- | Runs microdns over a zone file's lines, on a web port and a DNS port, with
an HMAC secret.
-}
withMicrodnsZone :: [String] -> PortNumber -> PortNumber -> [String] -> (ProcessHandle -> IO a) -> IO a
withMicrodnsZone zone webPort port flags act =
    withMicrodnsAuth writeSecret zone webPort port flags $ const act

{- | The same with the flags that an action returns for the web API's
authentication, given a directory for its files. The logs of microdns are in
the file @log@ of that directory.
-}
withMicrodnsAuth :: (FilePath -> IO [String]) -> [String] -> PortNumber -> PortNumber -> [String] -> (FilePath -> ProcessHandle -> IO a) -> IO a
withMicrodnsAuth auth zone webPort port flags act =
    withSystemTempDirectory "microdns-test" $ \dir ->
        withFile (dir <> "/log") WriteMode $ \logs -> do
            authFlags <- auth dir
            cmd <- microdns dir zone webPort port $ authFlags <> flags
            withCreateProcess cmd{std_out = UseHandle logs, std_err = UseHandle logs} $ \_ _ _ -> act dir

-- | The secret of 'withMicrodnsZone', and its flags.
writeSecret :: FilePath -> IO [String]
writeSecret dir = do
    writeFile (dir <> "/secret") "unsafe"
    pure ["--webHmacSecretFile", dir <> "/secret"]

-- | Runs microdns, expected to stop by itself: its exit code and stderr.
runToExit :: PortNumber -> [String] -> IO (Maybe ExitCode, String)
runToExit port flags =
    withSystemTempDirectory "microdns-test" $ \dir -> do
        webPort <- freePort
        cmd <- microdns dir smallZone webPort port flags
        result <- timeout 10_000_000 $ readCreateProcessWithExitCode cmd ""
        pure $ case result of
            Nothing -> (Nothing, "")
            Just (code, _, err) -> (Just code, err)

-- | Asks again until microdns answers, stops, or fifty tries fail.
untilAnswer :: ProcessHandle -> IO (Maybe DNS.DNSMessage) -> IO (Maybe DNS.DNSMessage)
untilAnswer = untilJust

untilJust :: ProcessHandle -> IO (Maybe a) -> IO (Maybe a)
untilJust process ask = go (50 :: Int)
  where
    go 0 = pure Nothing
    go n = do
        exited <- getProcessExitCode process
        result <- ask
        case (exited, result) of
            (Just _, _) -> pure Nothing
            (_, Just m) -> pure $ Just m
            _ -> threadDelay 100_000 >> go (n - 1)

type Ask = HostAddress -> PortNumber -> DNS.Domain -> DNS.TYPE -> IO (Maybe DNS.DNSMessage)

{- | On an unconnected socket: microdns's reply from a socket on every address
leaves from 127.0.0.1, the source Linux picks on loopback, not from the
address that was asked. The other server never reads, so any reply is
microdns's.
-}
askUDP :: Ask
askUDP host port name qtype = asking Datagram $ \skt -> do
    sendAllTo skt (query name qtype) $ SockAddrInet port host
    recv skt 4096

askTCP :: Ask
askTCP host port name qtype = asking Stream $ \skt -> do
    connect skt $ SockAddrInet port host
    askOnTCP skt name qtype

-- | Sends a query on an open connection and reads one framed answer.
askOnTCP :: Socket -> DNS.Domain -> DNS.TYPE -> IO ByteString
askOnTCP skt0 name qtype = do
    sendAll skt0 $ frame $ query name qtype
    prefix <- exactly skt0 2
    maybe (ioError $ userError "no length") (exactly skt0) $ frameLength prefix
  where
    exactly :: Socket -> Int -> IO ByteString
    exactly _ 0 = pure ""
    exactly skt n = do
        bs <- recv skt n
        if ByteString.null bs
            then ioError $ userError "closed"
            else (bs <>) <$> exactly skt (n - ByteString.length bs)

-- | A query without EDNS, so a UDP answer has 512 bytes at most.
query :: DNS.Domain -> DNS.TYPE -> ByteString
query name qtype = DNS.encode $ DNS.makeQuery 42 (DNS.Question name qtype) $ DNS.ednsEnabled DNS.FlagClear

-- | Reads one answer, within a second.
asking :: SocketType -> (Socket -> IO ByteString) -> IO (Maybe DNS.DNSMessage)
asking typ act = do
    result <- try $ timeout 1_000_000 $ withSocket typ act
    pure $ case result :: Either IOException (Maybe ByteString) of
        Right (Just bs) -> either (const Nothing) Just $ DNS.decode bs
        _ -> Nothing
