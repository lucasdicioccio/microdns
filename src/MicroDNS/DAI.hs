module MicroDNS.DAI (
    module MicroDNS.DAI,
    Transport (..),
) where

import Data.Text (Text)
import qualified Network.DNS as DNS
import Network.Socket (SockAddr, Socket)

import MicroDNS.Transport (Transport (..))

type Reason = Text

data Response
    = Ignore Reason
    | RespondMessage !DNS.DNSMessage
    deriving (Show)

data Request
    = Request
    { requestAddr :: !SockAddr
    , requestTransport :: !Transport
    , requestMessage :: !DNS.DNSMessage
    }
    deriving (Show)

type Handler = Request -> (Response -> IO ()) -> IO ()

type Middleware = Handler -> Handler
