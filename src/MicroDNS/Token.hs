{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}

{- | Tokens for the registration API: JSON Web Tokens signed with a private key
that microdns never sees, and saying with grants which records their bearer may
touch.

Whatever is missing, unknown or out of shape refuses the whole token: a grant
that microdns does not understand could be one meant to be narrower.
-}
module MicroDNS.Token (
    -- * names
    Labels,
    parseLabels,
    parseLeaf,
    renderLabels,

    -- * grants
    RecordType (..),
    Action (..),
    NamePattern (..),
    Grant (..),
    covers,

    -- * keys
    VerificationKeys,
    parseVerificationKeys,
    parseSigningKey,
    generateSigningKey,
    publicKeySet,
    verificationKeysOf,
    trusts,

    -- * tokens
    Audience,
    Verifier (..),
    Claims (..),
    TokenError (..),
    verifyToken,
    mintToken,
) where

import Control.Monad (unless, when)
import qualified Crypto.JOSE.Compact as JOSE
import qualified Crypto.JOSE.JWK as JOSE
import qualified Crypto.JOSE.JWS as JOSE
import Data.Aeson (FromJSON (..), ToJSON (..), (.:), (.:?), (.=))
import qualified Data.Aeson as Aeson
import qualified Data.Aeson.Key as Key
import qualified Data.Aeson.KeyMap as KeyMap
import Data.Aeson.Types (Parser, parseEither)
import Data.Bifunctor (first)
import Data.ByteString (ByteString)
import qualified Data.ByteString.Lazy as LByteString
import Data.Char (isAsciiLower, isAsciiUpper, isDigit)
import Data.Foldable (toList, traverse_)
import Data.Functor.Const (Const (..))
import Data.Functor.Identity (Identity (..))
import Data.List (isSuffixOf, (\\))
import Data.Maybe (fromMaybe)
import qualified Data.Scientific as Scientific
import qualified Data.Set as Set
import Data.Text (Text)
import qualified Data.Text as Text
import Data.Time.Clock.POSIX (POSIXTime)

{- | A name as its lowercase labels, leftmost first and without the root. Names
are only ever compared this way, never as text.
-}
type Labels = [Text]

{- | Reads a name, with or without a trailing dot. Only letters, digits, @-@ and
@_@ make a label: in particular no backslash, which DNS libraries read as the
start of an escape (@a\\.b@ is one label, not two).
-}
parseLabels :: Text -> Maybe Labels
parseLabels txt
    | all validLabel labels && Text.length name <= 253 = Just $ map Text.toLower labels
    | otherwise = Nothing
  where
    name = fromMaybe txt $ Text.stripSuffix "." txt
    labels = Text.splitOn "." name

    validLabel l = not (Text.null l) && Text.length l <= 63 && Text.all validChar l
    validChar c = isAsciiLower c || isAsciiUpper c || isDigit c || c == '-' || c == '_'

{- | Reads a name relative to an apex, as in the registration URLs: no trailing
dot, and the leftmost label may be the wildcard @*@.
-}
parseLeaf :: Text -> Maybe Labels
parseLeaf txt
    | "." `Text.isSuffixOf` txt = Nothing
    | txt == "*" = Just ["*"]
    | otherwise = case Text.stripPrefix "*." txt of
        Just rest -> ("*" :) <$> parseLabels rest
        Nothing -> parseLabels txt

renderLabels :: Labels -> Text
renderLabels = Text.intercalate "."

data RecordType = A | AAAA | TXT
    deriving (Show, Eq, Ord, Enum, Bounded)

-- | What may be done to a record.
data Action
    = Set
    | Delete
    | List
    | -- | make tenants of the challenge zone ("MicroDNS.Challenge")
      Enrol
    deriving (Show, Eq, Ord, Enum, Bounded)

data NamePattern
    = -- | this name only; a wildcard name is only its own record
      Exact Labels
    | -- | this name and every name below it
      Suffix Labels
    deriving (Show, Eq)

data Grant = Grant
    { grantApex :: Labels
    , grantName :: NamePattern
    , grantTypes :: Set.Set RecordType
    , grantActions :: Set.Set Action
    }
    deriving (Show, Eq)

-- | Whether a grant covers an action on a type of record, at a leaf of an apex.
covers :: Grant -> Action -> RecordType -> Labels -> Labels -> Bool
covers grant action typ apex leaf =
    action `Set.member` grantActions grant
        && typ `Set.member` grantTypes grant
        && apex == grantApex grant
        && case grantName grant of
            Exact name -> leaf == name
            Suffix name -> name `isSuffixOf` leaf

typeName :: RecordType -> Text
typeName = Text.pack . show

actionName :: Action -> Text
actionName = Text.toLower . Text.pack . show

instance FromJSON Grant where
    parseJSON = Aeson.withObject "grant" $ \o -> do
        onlyFields "grant" ["apex", "name", "types", "actions"] o
        Grant
            <$> (o .: "apex" >>= name "apex" parseLabels)
            <*> (o .: "name" >>= pattern)
            <*> (o .: "types" >>= someOf "type" typeName)
            <*> (o .: "actions" >>= someOf "action" actionName)
      where
        pattern :: Aeson.Value -> Parser NamePattern
        pattern = Aeson.withObject "name" $ \o -> do
            onlyFields "name" ["exact", "suffix"] o
            exact <- o .:? "exact"
            suffix <- o .:? "suffix"
            case (exact, suffix) of
                (Just n, Nothing) -> Exact <$> name "exact" (orApex parseLeaf) n
                (Nothing, Just n) -> Suffix <$> name "suffix" (orApex parseLabels) n
                _ -> fail "name: wants either exact or suffix"

        -- as in the zone files
        orApex :: (Text -> Maybe Labels) -> Text -> Maybe Labels
        orApex _ "@" = Just []
        orApex parse n = parse n

        name :: String -> (Text -> Maybe Labels) -> Text -> Parser Labels
        name field parse = maybe (fail $ field <> ": not a valid name") pure . parse

        someOf :: (Ord a, Enum a, Bounded a) => String -> (a -> Text) -> [Text] -> Parser (Set.Set a)
        someOf what _ [] = fail $ "no " <> what
        someOf what render values = Set.fromList <$> traverse known values
          where
            known v = maybe (fail $ "unknown " <> what) pure $ lookup v [(render x, x) | x <- [minBound ..]]

onlyFields :: String -> [Aeson.Key] -> Aeson.Object -> Parser ()
onlyFields what known o =
    case KeyMap.keys o \\ known of
        [] -> pure ()
        unknown -> fail $ what <> ": unknown field " <> show (map Key.toText unknown)

instance ToJSON Grant where
    toJSON grant =
        Aeson.object
            [ "apex" .= (renderLabels (grantApex grant) <> ".")
            , "name" .= case grantName grant of
                Exact n -> Aeson.object ["exact" .= orApex n]
                Suffix n -> Aeson.object ["suffix" .= orApex n]
            , "types" .= map typeName (toList $ grantTypes grant)
            , "actions" .= map actionName (toList $ grantActions grant)
            ]
      where
        orApex [] = "@"
        orApex n = renderLabels n

-- | Public keys, at least one, all fit for one of the 'allowedAlgorithms'.
newtype VerificationKeys = VerificationKeys [JOSE.JWK]

{- | The only signatures accepted, whatever the header of a token asks for. Both
are asymmetric, and each goes with one kind of key: there is no way to have
the bytes of a public key used as a shared secret.
-}
allowedAlgorithms :: Set.Set JOSE.Alg
allowedAlgorithms = Set.fromList [JOSE.EdDSA, JOSE.ES256]

-- | The one algorithm for a key.
algorithmFor :: JOSE.JWK -> Either String JOSE.Alg
algorithmFor key = case view JOSE.jwkMaterial key of
    JOSE.OKPKeyMaterial (JOSE.Ed25519Key _ _) -> declared JOSE.EdDSA
    JOSE.ECKeyMaterial ec | view JOSE.ecCrv ec == JOSE.P_256 -> declared JOSE.ES256
    _ -> Left "only Ed25519 (EdDSA) and P-256 (ES256) keys are supported"
  where
    declared alg
        | maybe True (== JOSE.JWSAlg alg) (view JOSE.jwkAlg key) = Right alg
        | otherwise = Left "the key is declared for another algorithm"

{- | Reads a JWK set, or a single JWK. Refuses an empty set, and the whole set
for one key that is private, symmetric, or not for verifying signatures.
-}
parseVerificationKeys :: LByteString.ByteString -> Either String VerificationKeys
parseVerificationKeys bytes = do
    -- aeson's messages quote what they read, which may be a private key
    value <- first (const "not JSON") $ Aeson.eitherDecode bytes
    keys <- first (const "neither a JWK nor a JWK set, or one with an unsupported key") $ parseEither parser value
    when (null keys) $ Left "no key"
    traverse_ check keys
    pure $ VerificationKeys keys
  where
    parser :: Aeson.Value -> Parser [JOSE.JWK]
    parser = Aeson.withObject "keys" $ \o ->
        if KeyMap.member "keys" o
            then o .: "keys"
            else pure <$> parseJSON (Aeson.Object o)

    check :: JOSE.JWK -> Either String ()
    check key = do
        _ <- algorithmFor key
        let material = view JOSE.jwkMaterial key
        unless (view JOSE.asPublicKey material == Just material) $
            Left "a private key: microdns only wants public ones"
        unless (maybe True (== JOSE.Sig) $ view JOSE.jwkUse key) $ Left "a key that is not for signatures"
        unless (maybe True (JOSE.Verify `elem`) $ view JOSE.jwkKeyOps key) $ Left "a key that is not for verifying"

-- | Reads the private JWK that signs tokens.
parseSigningKey :: LByteString.ByteString -> Either String JOSE.JWK
parseSigningKey bytes = do
    key <- maybe (Left "not a JWK") Right $ Aeson.decode bytes
    _ <- algorithmFor key
    let material = view JOSE.jwkMaterial key
    when (view JOSE.asPublicKey material == Just material) $ Left "a public key: signing wants the private one"
    pure key

-- | An Ed25519 key, identified by the start of its thumbprint.
generateSigningKey :: IO JOSE.JWK
generateSigningKey = do
    key <- JOSE.genJWK $ JOSE.OKPGenParam JOSE.Ed25519
    let thumbprint = view JOSE.thumbprint key :: JOSE.Digest JOSE.SHA256
        kid = Text.take 16 $ Text.pack $ show thumbprint
    pure $ runIdentity $ JOSE.jwkKid (const $ Identity $ Just kid) key

-- | The public half of a key, as the JWK set that 'parseVerificationKeys' reads.
publicKeySet :: JOSE.JWK -> Maybe JOSE.JWKSet
publicKeySet key = JOSE.JWKSet . pure <$> view JOSE.asPublicKey key

-- | The public half of a key, to verify what it signs.
verificationKeysOf :: JOSE.JWK -> Maybe VerificationKeys
verificationKeysOf key = VerificationKeys . pure <$> view JOSE.asPublicKey key

-- | Whether the public half of a key is among some keys, whatever its name.
trusts :: VerificationKeys -> JOSE.JWK -> Bool
trusts (VerificationKeys keys) key = publicMaterial key `elem` map publicMaterial keys
  where
    publicMaterial k = view JOSE.asPublicKey $ view JOSE.jwkMaterial k

type Audience = Text

data Verifier = Verifier
    { verifierKeys :: VerificationKeys
    , verifierAudience :: Audience
    }

-- | What a valid token says.
data Claims = Claims
    { claimsAudience :: [Audience]
    , claimsNotBefore :: POSIXTime
    , claimsExpiry :: POSIXTime
    , claimsTokenId :: Maybe Text
    -- ^ given when the token may be used only once
    , claimsGrants :: [Grant]
    }
    deriving (Show, Eq)

data TokenError
    = -- | not a signed token
      Undecodable
    | -- | signed, or not, in a way that is not allowed
      AlgorithmRefused
    | BadSignature
    | -- | a valid signature on claims that are missing or not understood
      BadClaims String
    | WrongAudience
    | Expired
    | NotYetValid
    deriving (Show, Eq)

{- | The claims of a token that is valid now. Nothing in the payload is looked at
before the signature is verified.
-}
verifyToken :: Verifier -> POSIXTime -> ByteString -> Either TokenError Claims
verifyToken (Verifier (VerificationKeys keys) audience) now token = do
    jws <- first (const Undecodable) (JOSE.decodeCompact (LByteString.fromStrict token) :: Either JOSE.Error (JOSE.CompactJWS JOSE.JWSHeader))
    payload <- first signatureError $ JOSE.verifyJWS settings (JOSE.JWKSet keys) jws
    value <- first (const $ BadClaims "not JSON") $ Aeson.eitherDecode (payload :: LByteString.ByteString)
    claims <- first BadClaims $ parseEither parseJSON value
    unless (audience `elem` claimsAudience claims) $ Left WrongAudience
    unless (now < claimsExpiry claims) $ Left Expired
    unless (now >= claimsNotBefore claims) $ Left NotYetValid
    pure claims
  where
    settings :: JOSE.ValidationSettings
    settings =
        runIdentity $
            JOSE.validationSettingsAlgorithms (const $ Identity allowedAlgorithms) JOSE.defaultValidationSettings

    signatureError :: JOSE.Error -> TokenError
    signatureError JOSE.JWSNoSignatures = AlgorithmRefused
    signatureError _ = BadSignature

instance FromJSON Claims where
    parseJSON = Aeson.withObject "claims" $ \o ->
        Claims
            <$> (o .: "aud" >>= audiences)
            <*> (o .: "nbf" >>= date "nbf")
            <*> (o .: "exp" >>= date "exp")
            -- not .:?, which takes null for an absent jti
            <*> traverse (Aeson.withText "jti" tokenId) (KeyMap.lookup "jti" o)
            <*> (o .: grantsClaim >>= grants)
      where
        audiences :: Aeson.Value -> Parser [Audience]
        audiences (Aeson.String a) = pure [a]
        audiences v = parseJSON v

        -- aeson reads null and "+inf" as a Double
        date :: String -> Aeson.Value -> Parser POSIXTime
        date field = Aeson.withScientific field $ \n ->
            case Scientific.toBoundedRealFloat n :: Either Double Double of
                Right seconds | seconds >= 0 && seconds < 253402300800 -> pure $ realToFrac seconds
                _ -> fail $ field <> ": not a date"

        tokenId :: Text -> Parser Text
        tokenId "" = fail "jti: empty"
        tokenId t = pure t

        grants :: [Grant] -> Parser [Grant]
        grants [] = fail "no grant"
        grants gs = pure gs

grantsClaim :: Aeson.Key
grantsClaim = "microdns_grants"

instance ToJSON Claims where
    toJSON claims =
        Aeson.object $
            [ "aud" .= claimsAudience claims
            , "nbf" .= seconds (claimsNotBefore claims)
            , "exp" .= seconds (claimsExpiry claims)
            , grantsClaim .= claimsGrants claims
            ]
                <> ["jti" .= t | Just t <- [claimsTokenId claims]]
      where
        seconds :: POSIXTime -> Integer
        seconds = floor

-- | Signs claims with a private key.
mintToken :: JOSE.JWK -> Claims -> IO (Either String ByteString)
mintToken key claims =
    case algorithmFor key of
        Left err -> pure $ Left err
        Right _ -> do
            signed <- JOSE.runJOSE $ do
                header <- JOSE.makeJWSHeader key
                JOSE.signJWS (Aeson.encode claims) (Identity (header, key))
            pure $ case signed of
                Left err -> Left $ show (err :: JOSE.Error)
                Right jws -> Right $ LByteString.toStrict $ JOSE.encodeCompact (jws :: JOSE.CompactJWS JOSE.JWSHeader)

-- | Reads through one of jose's lenses.
view :: ((a -> Const a a) -> s -> Const a s) -> s -> a
view l = getConst . l Const
