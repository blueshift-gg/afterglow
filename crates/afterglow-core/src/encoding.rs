//! Serde helpers for fixed-size base58 arrays and base64 byte vectors.

/// base58 <-> `[u8; 32]`.
pub mod b58_32 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&bs58::encode(v).into_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let v = bs58::decode(&s).into_vec().map_err(D::Error::custom)?;
        v.try_into().map_err(|_| D::Error::custom("expected 32 bytes"))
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
        #[serde(with = "super::b64")]
        b: Vec<u8>,
    }

    #[test]
    fn roundtrip_and_rejects() {
        let t = T { a: [4; 32], b: vec![1, 2, 3] };
        let j = serde_json::to_string(&t).unwrap();
        assert_eq!(serde_json::from_str::<T>(&j).unwrap(), t);
        assert!(serde_json::from_str::<T>(r#"{"a":"abc","b":"AQID"}"#).is_err());
        assert!(serde_json::from_str::<T>(&format!(r#"{{"a":"{}","b":"!!"}}"#, bs58::encode([4u8; 32]).into_string())).is_err());
    }
}
