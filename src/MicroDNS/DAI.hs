module MicroDNS.DAI (
    module MicroDNS.DAI,
    Transport (..),
) where

import Data.Text (Text)
import Data.Vault.Lazy (Vault)
import qualified Data.Vault.Lazy as Vault
import qualified Network.DNS as DNS
import Network.Socket (SockAddr)

import MicroDNS.Transport (Transport (..))

{- | Why a request is ignored. It labels the @dns_ignores@ counter, so keep to
a few fixed texts: nothing taken from the request.
-}
type Reason = Text

data Response
    = -- | Send nothing: the request is dealt with, no other handler is asked.
      Ignore Reason
    | RespondMessage !DNS.DNSMessage
    | -- | "Not mine": the next handler, if there is one, is asked. The server
      -- answers REFUSED to a request that every handler declined.
      Decline
    deriving (Show)

data Request
    = Request
    { requestAddr :: !SockAddr
    , requestTransport :: !Transport
    , requestMessage :: !DNS.DNSMessage
    , requestVault :: Vault
    {- ^ what middlewares attach to the request for the handlers they wrap, as
    in WAI; empty when it comes from the server
    -}
    }

-- | Leaves the vault out: its contents have no 'Show'.
instance Show Request where
    showsPrec d req =
        showParen (d > 10) $
            showString "Request {requestAddr = "
                . shows (requestAddr req)
                . showString ", requestTransport = "
                . shows (requestTransport req)
                . showString ", requestMessage = "
                . shows (requestMessage req)
                . showString "}"

-- | A request with an empty vault.
newRequest :: SockAddr -> Transport -> DNS.DNSMessage -> Request
newRequest addr transport message = Request addr transport message Vault.empty

requestQuestions :: Request -> [DNS.Question]
requestQuestions = DNS.question . requestMessage

{- | Answers a request by giving one response to the continuation, before
returning. The continuation sends the response, so it may throw.
-}
type Handler = Request -> (Response -> IO ()) -> IO ()

type Middleware = Handler -> Handler

-- | An answer without records, for a request that gets an error code.
errorResponse :: DNS.RCODE -> Request -> DNS.DNSMessage
errorResponse rcode req =
    DNS.defaultResponse
        { DNS.header =
            DNS.DNSHeader
                { DNS.identifier = DNS.identifier $ DNS.header $ requestMessage req
                , DNS.flags = (DNS.flags $ DNS.header DNS.defaultResponse){DNS.rcode = rcode, DNS.authAnswer = False}
                }
        , DNS.question = requestQuestions req
        }
