{-# LANGUAGE DataKinds #-}
{-# LANGUAGE KindSignatures #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RoleAnnotations #-}

{- | Who may do what on the registration API.

A request is authorized by a token, or by the deprecated shared-secret HMAC
where one is configured. The result, 'ActionAuthorized', cannot be built
outside of this module and is what says which record to write: a handler has no
way to write another one.
-}
module MicroDNS.Authorization (
    -- * configuration
    Authenticator,
    SharedSecret,
    newAuthenticator,
    maxUsedTokens,

    -- * requests
    Credentials (..),
    Method (..),
    credentialsMethod,
    AuthError (..),
    authErrorLabel,

    -- * writing records
    ActionAuthorized,
    Authority (..),
    authorizedBy,
    authorizeSet,
    setRecord,
    authorizeDelete,
    deleteRecords,

    -- * enrolling tenants
    authorizeEnrol,
    enrolledGrant,

    -- * reading records
    ListAuthorized,
    authorizeList,
    listRecords,
) where

import qualified Crypto.Hash.SHA256 as SHA256
import Data.Bits (xor, (.|.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as ByteString
import qualified Data.ByteString.Base16 as Base16
import Data.Foldable (find)
import Data.IORef (IORef, atomicModifyIORef', newIORef)
import Data.List (stripPrefix)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, isJust)
import qualified Data.Set as Set
import Data.Text (Text)
import qualified Data.Text as Text
import qualified Data.Text.Encoding as Text
import Data.Time.Clock.POSIX (POSIXTime, getPOSIXTime)
import qualified Network.DNS as DNS

import MicroDNS.Handler (Apex (..), apexFromText)
import qualified MicroDNS.RecordStore as Store
import MicroDNS.Token

type SharedSecret = ByteString

data Authenticator = Authenticator
    { tokenVerifier :: Maybe Verifier
    , sharedSecret :: Maybe SharedSecret
    , usedTokens :: IORef (Map.Map ByteString POSIXTime)
    -- ^ expiry of the single-use tokens already used, by the hash of their id
    }

-- | Without a verifier nor a secret, every request is refused.
newAuthenticator :: Maybe Verifier -> Maybe SharedSecret -> IO Authenticator
newAuthenticator verifier secret = Authenticator verifier secret <$> newIORef Map.empty

{- | Single-use tokens remembered at once, until they expire. When there are
more, further ones are refused rather than one forgotten.
-}
maxUsedTokens :: Int
maxUsedTokens = 10000

-- | What a request brings: its @Authorization@ and @x-microdns-hmac@ headers.
data Credentials = Credentials
    { authorizationHeader :: Maybe Text
    , hmacHeader :: Maybe Text
    }

-- | Hides the headers.
instance Show Credentials where
    show = show . credentialsMethod

data Method = ByToken | ByHmac | NoMethod
    deriving (Eq)

-- | As in the metrics.
instance Show Method where
    show ByToken = "token"
    show ByHmac = "hmac"
    show NoMethod = "none"

{- | A bearer token decides alone: a refused one is not made up for by an HMAC.
Other @Authorization@ schemes are for somebody else, such as a proxy.
-}
credentialsMethod :: Credentials -> Method
credentialsMethod creds
    | isJust (bearerToken creds) = ByToken
    | isJust (hmacHeader creds) = ByHmac
    | otherwise = NoMethod

bearerToken :: Credentials -> Maybe Text
bearerToken creds = do
    (scheme, rest) <- Text.breakOn " " . Text.strip <$> authorizationHeader creds
    if Text.toLower scheme == "bearer" then Just (Text.strip rest) else Nothing

data AuthError
    = NoCredentials
    | -- | tokens, or HMACs, are not configured, or not accepted for this action
      MethodDisabled
    | HmacMismatch
    | TokenRefused TokenError
    | -- | a single-use token that was used already
      TokenReplayed
    | -- | see 'maxUsedTokens'
      TooManyUsedTokens
    | -- | a valid token, for a name that a grant cannot be compared with
      NameRefused
    | -- | a valid token, none of whose grants covers the request
      NotCovered
    deriving (Show, Eq)

-- | A fixed word per error, for metrics and responses.
authErrorLabel :: AuthError -> Text
authErrorLabel err = case err of
    NoCredentials -> "no-credentials"
    MethodDisabled -> "disabled"
    HmacMismatch -> "bad-hmac"
    TokenRefused Undecodable -> "malformed"
    TokenRefused AlgorithmRefused -> "bad-algorithm"
    TokenRefused BadSignature -> "bad-signature"
    TokenRefused (BadClaims _) -> "bad-claims"
    TokenRefused WrongAudience -> "wrong-audience"
    TokenRefused Expired -> "expired"
    TokenRefused NotYetValid -> "not-yet-valid"
    TokenReplayed -> "replayed"
    TooManyUsedTokens -> "too-many-used-tokens"
    NameRefused -> "bad-name"
    NotCovered -> "not-covered"

data Authority
    = ByGrant Grant
    | -- | the shared secret opens every name and type
      BySharedSecret
    deriving (Show, Eq)

-- | Leave to do one action to the records of one type at one name.
data ActionAuthorized (action :: Action) = ActionAuthorized
    { authorizedBy :: Authority
    , authorizedName :: ByteString
    , authorizedType :: RecordType
    }
    deriving (Show)

-- no coercing the leave to do one action into that to do another
type role ActionAuthorized nominal

{- | Decides whether a request may set a record of a type, at a leaf of an apex
(the default one when the request names none).
-}
authorizeSet :: Authenticator -> Apex -> Credentials -> RecordType -> Maybe Text -> Text -> IO (Either AuthError (ActionAuthorized 'Set))
authorizeSet auth defaultApex creds typ apex leaf =
    case credentialsMethod creds of
        NoMethod -> pure $ Left NoCredentials
        ByHmac -> pure $ ActionAuthorized BySharedSecret legacyName typ <$ checkHmac auth creds (fromMaybe "" apex <> leaf)
        ByToken -> withToken auth creds $ decideByGrants Set defaultApex typ apex leaf
  where
    legacyName = mconcat [Text.encodeUtf8 leaf, ".", getApex $ maybe defaultApex apexFromText apex]

{- | Decides whether a request may delete records, as 'authorizeSet' does. Only
by token: an HMAC says nothing of the action, so one seen on a registration
would delete it.
-}
authorizeDelete :: Authenticator -> Apex -> Credentials -> RecordType -> Maybe Text -> Text -> IO (Either AuthError (ActionAuthorized 'Delete))
authorizeDelete auth defaultApex creds typ apex leaf =
    case credentialsMethod creds of
        NoMethod -> pure $ Left NoCredentials
        ByHmac -> pure $ Left MethodDisabled
        ByToken -> withToken auth creds $ decideByGrants Delete defaultApex typ apex leaf

{- | Decides whether a request may make a tenant at a leaf of an apex, as
'authorizeDelete' does. The leaf is drawn by the server, so only a grant for
every name below the apex can cover it.
-}
authorizeEnrol :: Authenticator -> Apex -> Credentials -> Text -> IO (Either AuthError (ActionAuthorized 'Enrol))
authorizeEnrol auth apex creds leaf =
    case credentialsMethod creds of
        NoMethod -> pure $ Left NoCredentials
        ByHmac -> pure $ Left MethodDisabled
        ByToken -> withToken auth creds $ decideByGrants Enrol apex TXT Nothing leaf

-- | The leaf of an enrolment, and the grant of its tenant: that name's TXT only.
enrolledGrant :: ActionAuthorized 'Enrol -> (Text, Grant)
enrolledGrant auth = (renderLabels leaf, Grant apex (Exact leaf) (Set.singleton TXT) (Set.fromList [Set, Delete]))
  where
    -- the name of a tenant is one label below the apex
    (leaf, apex) = splitAt 1 $ Text.splitOn "." $ Text.dropWhileEnd (== '.') $ Text.decodeUtf8 $ authorizedName auth

-- | The callers' types say which action this is the leave for.
decideByGrants :: Action -> Apex -> RecordType -> Maybe Text -> Text -> [Grant] -> Either AuthError (ActionAuthorized action)
decideByGrants action defaultApex typ apex leaf grants = do
    apexLabels <- orElse NameRefused $ parseLabels =<< maybe (decodeApex defaultApex) Just apex
    leafLabels <- orElse NameRefused $ parseLeaf leaf
    let name = renderLabels (leafLabels <> apexLabels)
    _ <- orElse NameRefused $ if Text.length name <= 253 then Just () else Nothing
    grant <- orElse NotCovered $ find (\g -> covers g action typ apexLabels leafLabels) grants
    pure $ ActionAuthorized (ByGrant grant) (Text.encodeUtf8 name <> ".") typ

-- | Not through 'normalizeName', which throws on what is not UTF-8.
decodeApex :: Apex -> Maybe Text
decodeApex = either (const Nothing) Just . Text.decodeUtf8' . getApex

{- | Sets the authorized record, until its expiry if it has one: in place of the
others of its name and type, or next to them when appending. 'Nothing' when
the data is not of the authorized type.

The shared secret keeps what it always did when not appending: its record
replaces those of every type at the name.
-}
setRecord :: ActionAuthorized 'Set -> Bool -> Maybe Store.Seconds -> DNS.RData -> Maybe (DNS.ResourceRecord, Store.Limits -> Store.Seconds -> Store.Store -> Either Store.StoreError Store.Store)
setRecord auth appending expiry rdata
    | typeOf rdata == Just typ = Just (record, \limits date -> Store.insert limits date replacing typ expiry record)
    | otherwise = Nothing
  where
    typ = authorizedType auth
    record = DNS.ResourceRecord (authorizedName auth) (dnsType typ) DNS.classIN 300 rdata

    replacing
        | appending = Store.ReplacingNothing
        | otherwise = case authorizedBy auth of
            BySharedSecret -> Store.ReplacingName
            ByGrant _ -> Store.ReplacingSet

{- | Deletes the records of the authorized name and type, or only the one with
some data, and says how many there were.
-}
deleteRecords :: ActionAuthorized 'Delete -> Maybe DNS.RData -> Store.Seconds -> Store.Store -> (Store.Store, Int)
deleteRecords auth value date = Store.delete date (authorizedName auth) (authorizedType auth) value

typeOf :: DNS.RData -> Maybe RecordType
typeOf (DNS.RD_A _) = Just A
typeOf (DNS.RD_AAAA _) = Just AAAA
typeOf (DNS.RD_TXT _) = Just TXT
typeOf _ = Nothing

dnsType :: RecordType -> DNS.TYPE
dnsType A = DNS.A
dnsType AAAA = DNS.AAAA
dnsType TXT = DNS.TXT

-- | Leave to read the records that some grants cover, or all of them.
newtype ListAuthorized = ListAuthorized (Maybe [Grant])

{- | Decides whether a request may list records. There is no name in it: the
grants for listing select what 'listRecords' shows. The HMAC is that of
@GET /registrations@.
-}
authorizeList :: Authenticator -> Credentials -> IO (Either AuthError ListAuthorized)
authorizeList auth creds =
    case credentialsMethod creds of
        NoMethod -> pure $ Left NoCredentials
        ByHmac -> pure $ ListAuthorized Nothing <$ checkHmac auth creds "GET /registrations"
        ByToken -> withToken auth creds $ \grants ->
            case filter (Set.member List . grantActions) grants of
                [] -> Left NotCovered
                listing -> Right $ ListAuthorized $ Just listing

listRecords :: ListAuthorized -> [DNS.ResourceRecord] -> [DNS.ResourceRecord]
listRecords (ListAuthorized Nothing) = id
listRecords (ListAuthorized (Just grants)) = filter visible
  where
    visible rr = fromMaybe False $ do
        typ <- typeOf $ DNS.rdata rr
        name <- either (const Nothing) Just $ Text.decodeUtf8' $ DNS.rrname rr
        labels <- parseLeaf $ fromMaybe name $ Text.stripSuffix "." name
        pure $ any (coversName typ labels) grants

    coversName typ labels grant =
        case stripPrefix (reverse $ grantApex grant) (reverse labels) of
            Just leaf -> covers grant List typ (grantApex grant) (reverse leaf)
            Nothing -> False

{- | Verifies the token of a request, then decides with its grants. A single-use
token is only used up by a request that they allow.
-}
withToken :: Authenticator -> Credentials -> ([Grant] -> Either AuthError a) -> IO (Either AuthError a)
withToken auth creds decide =
    case (tokenVerifier auth, bearerToken creds) of
        (Just verifier, Just token) -> do
            now <- getPOSIXTime
            let decided = do
                    claims <- either (Left . TokenRefused) Right $ verifyToken verifier now $ Text.encodeUtf8 token
                    (,) claims <$> decide (claimsGrants claims)
            case decided of
                Left err -> pure $ Left err
                Right (claims, result) -> (result <$) <$> useToken auth now claims
        _ -> pure $ Left MethodDisabled

{- | Remembers a single-use token, and refuses it the second time. Expired ones
are forgotten a while after their expiry, for the requests that were verified
just before.
-}
useToken :: Authenticator -> POSIXTime -> Claims -> IO (Either AuthError ())
useToken auth now claims =
    case claimsTokenId claims of
        Nothing -> pure $ Right ()
        Just tokenId -> atomicModifyIORef' (usedTokens auth) $ use $ SHA256.hash $ Text.encodeUtf8 tokenId
  where
    use key used
        | key `Map.member` used = (used, Left TokenReplayed)
        | Map.size used < maxUsedTokens = (Map.insert key expiry used, Right ())
        | Map.size kept < maxUsedTokens = (Map.insert key expiry kept, Right ())
        | otherwise = (kept, Left TooManyUsedTokens)
      where
        kept = Map.filter (> now - 60) used
    expiry = claimsExpiry claims

checkHmac :: Authenticator -> Credentials -> Text -> Either AuthError ()
checkHmac auth creds message =
    case (sharedSecret auth, hmacHeader creds) of
        (Just secret, Just attempt)
            | constantTimeEq (Text.encodeUtf8 attempt) (Base16.encode $ SHA256.hmac secret $ Text.encodeUtf8 message) -> Right ()
            | otherwise -> Left HmacMismatch
        _ -> Left MethodDisabled

-- | Takes as long wherever the first difference is.
constantTimeEq :: ByteString -> ByteString -> Bool
constantTimeEq a b =
    ByteString.length a == ByteString.length b
        && ByteString.foldl' (.|.) 0 (ByteString.packZipWith xor a b) == 0

orElse :: e -> Maybe a -> Either e a
orElse err = maybe (Left err) Right
