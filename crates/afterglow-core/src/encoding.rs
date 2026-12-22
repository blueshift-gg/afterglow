//! Serde helpers for fixed-size base58 arrays and base64 byte vectors.

/// Decode a base58 string into exactly `N` bytes.
pub fn decode_b58<const N: usize>(s: &str) -> Option<[u8; N]> {
    bs58::decode(s).into_vec().ok()?.try_into().ok()
}

/// Decode a base58 string into a 32-byte array.
pub fn decode_b58_32(s: &str) -> Option<[u8; 32]> {
    decode_b58::<32>(s)
}

/// base58 <-> `[u8; 32]`.
pub mod b58_32 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&bs58::encode(v).into_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        super::decode_b58::<32>(&s).ok_or_else(|| D::Error::custom("expected base58 32 bytes"))
    }
}

/// base58 <-> `[u8; 64]`.
pub mod b58_64 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&bs58::encode(v).into_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let s = String::deserialize(d)?;
        super::decode_b58::<64>(&s).ok_or_else(|| D::Error::custom("expected base58 64 bytes"))
    }
}

/// base58 <-> `Vec<[u8; 32]>`.
pub mod b58_32_vec {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        let strs: Vec<String> = v.iter().map(|b| bs58::encode(b).into_string()).collect();
        strs.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|s| {
                super::decode_b58::<32>(s)
                    .ok_or_else(|| D::Error::custom("expected base58 32 bytes"))
            })
            .collect()
    }
}

/// standard base64 <-> `Vec<u8>`.
pub mod b64 {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD.decode(s).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "super::b58_32")]
        a: [u8; 32],
        #[serde(with = "super::b58_64")]
        c: [u8; 64],
        #[serde(with = "super::b64")]
        b: Vec<u8>,
    }

    #[test]
    fn roundtrip_and_rejects() {
        let t = T {
            a: [4; 32],
            c: [5; 64],
            b: vec![1, 2, 3],
        };
        let j = serde_json::to_string(&t).unwrap();
        assert_eq!(serde_json::from_str::<T>(&j).unwrap(), t);
        assert!(serde_json::from_str::<T>(r#"{"a":"abc","c":"abc","b":"AQID"}"#).is_err());
        assert!(
            serde_json::from_str::<T>(&format!(
                r#"{{"a":"{}","c":"{}","b":"!!"}}"#,
                bs58::encode([4u8; 32]).into_string(),
                bs58::encode([5u8; 64]).into_string()
            ))
            .is_err()
        );
    }
}
