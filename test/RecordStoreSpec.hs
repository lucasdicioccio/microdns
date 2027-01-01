{-# LANGUAGE OverloadedStrings #-}

-- | Record sets, their expiry and limits, at dates chosen by the checks.
module RecordStoreSpec (recordStoreChecks) where

import Data.ByteString (ByteString)
import qualified Network.DNS as DNS

import MicroDNS.RecordStore
import MicroDNS.Token (RecordType (..))

recordStoreChecks :: [(String, IO Bool)]
recordStoreChecks =
    [ check "a set is replaced, the other types and names stay" $
        values 0 (filled [set TXT "a." "new"]) == [("a.", "a1"), ("a.", "new"), ("b.", "b1")]
    , check "a name is replaced whole, the other names stay" $
        values 0 (filled [insert roomy 0 ReplacingName TXT Nothing $ rr TXT "a." "new"]) == [("a.", "new"), ("b.", "b1")]
    , check "names are the same whatever the case and the trailing dot" $
        values 0 (filled [set A "A" "new"]) == [("A", "new"), ("a.", "t1"), ("b.", "b1")]
    , check "a value is added to its set" $
        values 0 (filled [add 0 Nothing "a." "t2"]) == [("a.", "a1"), ("a.", "t2"), ("a.", "t1"), ("b.", "b1")]
    , check "adding a value again keeps one, with the new expiry" $
        let store = from [add 0 (Just 10) "a." "x", add 5 (Just 20) "a." "x"]
         in size store == 1 && values 15 store == [("a.", "x")] && null (values 20 store)
    , check "an expired record is not read, before any sweep" $
        let store = from [add 0 (Just 10) "a." "short", add 0 Nothing "a." "long"]
         in size store == 2 && length (values 9.9 store) == 2 && values 10 store == [("a.", "long")]
    , check "a sweep removes what is expired only" $
        let store = from [add 0 (Just 10) "a." "x", add 0 (Just 20) "b." "x", add 0 Nothing "c." "x"]
         in map (size . (`sweep` store)) [9, 10, 20, 1e9] == [3, 2, 1, 1]
    , check "the TTL is that of the first to expire in the set, 300 at most" $
        let store = from [add 0 (Just 1000) "a." "x", add 0 (Just 2000) "a." "y", add 0 (Just 5) "b." "x"]
         in map (map DNS.rrttl . (`records` store)) [0, 990.5, 1000] == [[300, 300, 5], [9, 9], [300]]
    , check "a deleted value leaves the others of its set, and the other types" $
        let (store, count) = delete 0 "A" TXT (Just $ DNS.RD_TXT "t1") $ filled [add 0 Nothing "a." "t2"]
         in count == 1 && values 0 store == [("a.", "a1"), ("a.", "t2"), ("b.", "b1")]
    , check "a deleted set leaves the other types and names" $
        let (store, count) = delete 0 "a." TXT Nothing $ filled [add 0 Nothing "a." "t2"]
         in count == 2 && values 0 store == [("a.", "a1"), ("b.", "b1")]
    , check "deleting what is not there, or has expired, counts nothing" $
        let counts = [snd $ delete 10 name typ value $ from [add 0 (Just 10) "a." "x", add 0 Nothing "b." "x"] | (name, typ, value) <- [("a.", TXT, Nothing), ("b.", A, Nothing), ("c.", TXT, Nothing), ("b.", TXT, Just $ DNS.RD_TXT "X")]]
         in counts == [0, 0, 0, 0]
    , check "over the limit of records, a new one is refused and one in place of another is not" $
        let store = from [add 0 Nothing "a." "x", add 0 (Just 10) "b." "x"]
            full = insert (Limits 2 2) 0
         in isLeft TooManyRecords (full ReplacingSet TXT Nothing (rr TXT "c." "x") store)
                && isLeft TooManyRecords (full ReplacingNothing TXT Nothing (rr TXT "a." "y") store)
                && (size <$> full ReplacingSet TXT Nothing (rr TXT "a." "y") store) == Right 2
                && (size <$> full ReplacingNothing TXT Nothing (rr TXT "a." "x") store) == Right 2
    , check "expired records leave their room" $
        let store = from [add 0 Nothing "a." "x", add 0 (Just 10) "b." "x"]
         in (size <$> insert (Limits 2 2) 10 ReplacingSet TXT Nothing (rr TXT "c." "x") store) == Right 2
    , check "over the limit of a set, a value is refused and other names are not" $
        let store = from [add 0 Nothing "a." "x", add 0 Nothing "a." "y"]
            full = insert (Limits 10 2) 0 ReplacingNothing TXT Nothing
         in isLeft TooManyValues (full (rr TXT "a." "z") store) && (size <$> full (rr TXT "b." "z") store) == Right 3
    ]
  where
    check name ok = (name, pure ok)

    isLeft err = either (== err) (const False)

    roomy = defaultLimits

    set typ name value = insert roomy 0 ReplacingSet typ Nothing $ rr typ name value
    add date expiry name value = insert roomy date ReplacingNothing TXT expiry $ rr TXT name value

    from :: [Store -> Either StoreError Store] -> Store
    from = foldl (\store step -> either (error . show) id $ step store) emptyStore

    filled steps = from $ [set A "a." "a1", set TXT "a." "t1", set TXT "b." "b1"] <> steps

    -- the store does not look into the data, so text does for every type
    rr :: RecordType -> DNS.Domain -> ByteString -> DNS.ResourceRecord
    rr typ name value = DNS.ResourceRecord name (if typ == TXT then DNS.TXT else DNS.A) DNS.classIN 300 $ DNS.RD_TXT value

    values :: Seconds -> Store -> [(DNS.Domain, ByteString)]
    values date store = [(DNS.rrname r, value) | r <- records date store, DNS.RD_TXT value <- [DNS.rdata r]]
