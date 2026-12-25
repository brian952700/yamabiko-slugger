// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Chrome 158 ClientHello templates (QUIC & TLS), ServerHello builder/validator,
//! ECH GREASE framing, and Chrome QUIC transport parameters (`chrome.go`, `clienthello.go`,
//! `template.go`, `serverhello.go`).

use crate::crypto::{HYBRID_KEM_CIPHER_SIZE, HYBRID_KEM_KEY_SIZE};
use crate::mimic::quic_initial::append_varint;
use crate::mimic::MimicError;
use crate::transport::decode_hex;
use rand::seq::SliceRandom;
use rand::Rng;
use std::sync::OnceLock;

/// Exact Chrome 158 QUIC ClientHello capture (`third_party/tsubasa/internal/mimic/chrome/quic_clienthello_158.hex`).
pub const QUIC_CLIENTHELLO_158_HEX: &str = "01000775030373960b15ebf21754e5ea06260d71534322987ff1fb6f9430353d67ac3670b9dd00000613011302130301000746001000050003026833000a000a000811ec001d00170018002b0003020304ca3400ba00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f44cd00050003026833001b0003020002003304ea04e811ec04c071e2c3b6393a78b229fa5176da4918857262c97733ca3c8902ecb7fd5118c05aaef32b1f79f97f851375e5e1a2c535b115cbb82b3b1fba66263ae6cf089a382ddb9495018e99c0b7b87b011a33926df1632ef09eefd60bcf864f5446874b618de20208494035c9a64b60647a2accac1a77725d5cc4f43cb8001c2c2bd13cec879d63b8ae3665c423c0a413e73ef8322434c15c5dd5702ba67d0f422e9da61931121111a834de402565a50cf6456381e227a77033bb59bb04fc52f19b1b2596b80cc6c3236cc9e37b69aaa82787ba81856594d01c9f2f0902e7da40bf82c4e15aba81e9202b870349938cc174c7d1620ba7f0059ec59e30a68186f1566c8c95e68a9746181aca170875a52894019f524c67d1791bd01b53b7ea338c2833c1fa1d6026244f035046f886003299cf30c92db3261976973e3711ec5bcc26053c2aca18e5ca0f77f71e709a12848868a75c457ef9705ab0c92a16490969024e46b3f6595b7c78af1cf1adaea2550a949b688674820687ab3cb2e0b74579e554696a36fd03519d528d25f385d0339066f820f727a42e18b2365bb2878334c55aafdc31ce1ec5532e500681d85b3c4ba6c3a14478546cbd25103a178a376cb2dc1b0e658a7bfafa4c00344a8684cd43f654edcc311bc4a4363032a9ac6ff1a52101086217f1cc061259d22552a0164efe8241fa2c28e0c18dac3584ff91506561b8c356ab80601d71f19617a312f31a4328d269d7b3c52f3c462259a06bc56c72d81f2534c805363e5cf605de3734c7e48c8183c2f4a18b1f878585696d3a9c31a85b7babb18705c25383f58b18176428daac0507a8c73aa67abb8cbbb1126bb6b85b113898a83a1353c120f491b011193a3212619a981f591f2bd001eb3984b86c62e6ac9ece16987428acc568725b92649ce070309b6af5abcc7f1a0adc447ddecc81410731fa848a2bf9a1a682b8dac4984b8c266ddba120f8c8c20394c8844a9a2c68fba59b14e738f03b558ee47977561c57e186c2155d485752d82567bf636525e0c7dda730a9a69f4986226c19018969a9677b0e3dc3cfc3aa278437c524c67d9dca4822479246dc17a8faa49a88240457674a2728e5a7325c57c35ff31067a87d0b4601f494855664b225624f397c8390f1363c45c986d612f3921bba650a7ecb1041f33688a82a56679ead054d6acac94e442c44d23008d894d191534fc663de40c8f961700b18c552b8c631fc1d1f58c34d5277811490d953c1b26b73dc228b8ba317085b070ea7283a70291eb7236306a3b6b29f33310f98f835e7c383a7f2802e3614de970a57f1135da06bbde70d205964b4703c0b03982871951b22af8f547e953164fa434e5b30538494873864607bc330066a1ce0b825a4caccfcf45a1d002c19247c9ab7bbcb9c38fee156bb7769892592285637e00b0646e8ad60693f84d332b90150b6b9aa3280b7d36105d0d912a20c664e759a4e69a5954267482c649a46a15106907b790016682af9a341bf8160e159647b0a0bda8a45c7380bdd361e0de34bd42873165296cb3850390502e150bde862a1db596b73f88783a88f19d6cc6c36c9d7b727c68338dff5c85cf1195edbc5c7d97786944a8182ac94884d078c89dcdfc01e15d19b9a509eee40017f8b843b75ead8deb3a7e20c936da544c903b2c1999257799cd1dd748024cc94a63398a4fe55698529ac34943d001d0020e5ad63857fbdc763a7bafd1b91febc64bd39f9db0bbf6e3fdb07cd2e0746ef6a002d000201010039005a09024067050480600000110c00000001000000018a0a2afa080240640f00040480f000000604806000000104800075307128044f524947c6b47e9df7ef7f9c0a19a61ee6e3936d903dbe030245c0070480600000200480010000000d00140012040308040401050308050501080606010201fe0d00da00000100012400202f54522531af45642e3d76d4c24bb5e0509167fbfda419421de73a2f94ac8a7700b024006e3a9451b6d386e77d377de0148b5fbc2b349d79eb0ade29f432f76f5435204ec9747fe0051c37d9e8136edd16fa33d97577729a0fecfce208aadecc6ede9e75cc62ce479d7902b4272a357ab8b30d534bae81282d5218d801449d0298c2f41b8f4b4dd123c0841a9b5cd49fbab6fe1cbcb9afa48d7215ef5a39c0c7207c05589be0e9be75d150ee6b639f5107e12ac0ebbf3420f715ae2450387346bc8a703b9cf37bf6deb741b96bc0dbd59b510000000e000c000009612e6578616d706c65";

/// Exact Chrome 158 TLS-over-TCP ClientHello capture (`third_party/tsubasa/internal/mimic/chrome/tls_clienthello_158.hex`).
pub const TLS_CLIENTHELLO_158_HEX: &str = "010007740303cdb69d88efd4471b4e8baba525a38b0485cf45ccab625629b08ca5dc4487436a202d5e231e8b31c49af6a9b14c9dbd6de1b908516f4ef6c388a95fe5b6819256d100208a8a130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f00350100070b5a5a000000120000ff01000100001b000302000200050005010000000044cd0005000302683200230000fe0d00ba00000100012a0020c47aae61fac308d2d5925158d2c80ce4a75629e071e214008a388321e256bb650090c1ba1b053cac7a2dc2b22d8bce59abdb11b1414b1190ba6a89214e0cb818bd63da84d681d16ba9935ac31664eb7edad02579d45ee4ec853e2759f6aa56bc89c46eb3e1062759f3718ce5c8e03aec960929844d33e7eee990615c98f33d10277ddfd8747dd36ef4fa00657732cd697ff55dc53f4643efcc102814f1d787539376110e222a2f96734c8dd51de6e0f7c5e0002d00020101003304ef04edeaea00010011ec04c056308a7db238de060f3bd3134d290e573ba9e1f276a9b2accde9c7894207ac85897920b07c5b5f93d0441c777fd4754a8c323ddf1b41b79c870e5a75899581205c7b65e13ae5513eb62a388b559ff095c191986b68820eb4834640b120e320b2ff0768bc4589bb38427482c755eab73bf709093a41bcdb2f8ebcc291a2022e1b9dce910fd3013c53a890e5168726cc8cf0f9bdd63355956124900a789867543b666e8fb114cc295a12764ecbc8caded7377036a145bc911c3c60aef93e7a591b8806b3188c4225050fe8608652320139c55d432712c846b09fc45cfa3bca6ff7171d794f1b169861b0af136997334721c2f0cc84a1ced10b5162576ee1866aa44301d467a46a1a2cc75aa131fc1983b732cc82a1199603bc870de6996c8dfb9362c89fc1014afe9a02a06460b1c16ea5f61026084837944e894599d46c099ac1036c00aef77ca5875105f665c3f821055a97b97067afdb460f0d276f9f94c2bc190158ab6eabc32aa44928df50178e574be0d51b8a743f32b065af345149413f1c776893594c9f6a9eac57b5c88b7beb80982a7cbc90d9604362a256ebb4334239f29cb87f721acf5aa5519a911a3271d1e6583b33ca05277450a65762309908a21243f42bddd73bb7259193095fc81c9235e73e96e11c2e9b00e1525c826ac035778fc4b0a1f6399514671498653cf64110ce448ddef866bbb41c0d4c90aca489fa9c83c1dcc64fc69aa0c097c48bcc01fc3c0f7044de91a38d70b719698e97978c4ed44e89bb15ca434ecf2097fdc250991828c380ab3387cf2147494b17a1509c8c5a796ada228116c952d963876072b439c444020761472b2b44029807a276031c60bd51c43677189742115b6634ea87795880a6596a93eb9cc14d287ac33bcfa3944fd3d937f61519c0d2a4c04a8b8866a8b7e7435271972d7098bec8030ab61e951c8cbe351baf22393e53cb6f2a01c4273ab5259a12da83d74a7a5f60ab5b892457a242464b9284eb4f4112138218cc1e938bf68116c7da84cb33b0e3a30ceb1b8731058d1ed22bf668608a3c78823510b9063a56949a76f54e02381faa491248a89696c9106cfb052bba399588aae49ab46c2b3370c8c56b5a14b530cb14f7670616455b5671e9d96571cab7d50aca3287139f2875cd3293f7fbbaef9631d3f63b6d67af9446b99c2465c52a0fb223ab403c731f01611aab505e2b0d356bc1c955aaf74530a8740765a4b975325b3aa5a6b4dc08d4fcace1e94be37890c8fb7e31fa8fb23053da69b876529d9ec96d5dda79f964045d5298d2d20602333b1c489cd4117eb2f7a59c1c430d512f7c4a8ccb2c4edf56cc6cc353e92bcd45ba39c1a6ca1e0ab432d09a8945c048cb44cf115f1eb00d40d80e9e698c8acb5735ccae4a126e11953e7a5a5e566aca41f47ded2aa454e3058e693d9323a7b6fab8c86482e80b060dcab3e4752b917954b1b7acce732b71cb9b465931d3612331050d6a5b5b31ebac0930775ae88ae451114dc651de44af1871ae927584aaa6c60ff262af4a927209155ad42d29c0cec8b51450f70e95d899cf25cd72e93439ca4c401c581258c1ba964bc534186c1498e0677ee3a270e311042cf4aa19842167f8f7e4a9454c0893f9f8d67b9941a39123e519d943f8946ebf13706341bc4943065e76296c4a79ac8002888837ceb3fab7143b64351b8111589ba254ab0308001d0020fcafb4080c6dfd9f3bf0d6e7c03dc9ca9ba0722247963fd5dc6ddb1d6c4db60f002b0007060a0a03040303000a000c000aeaea11ec001d001700180010000e000c02683208687474702f312e31000b00020100000d001a00183a3a09040905090604030804040105030805050108060601ca3400ba00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f0000000e000c000009612e6578616d706c65001700009a9a000100";

pub const EXT_SERVER_NAME: u16 = 0;
pub const EXT_SUPPORTED_GROUPS: u16 = 10;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
pub const EXT_ALPN: u16 = 16;
pub const EXT_PRE_SHARED_KEY: u16 = 41;
pub const EXT_EARLY_DATA: u16 = 42;
pub const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub const EXT_KEY_SHARE: u16 = 51;
pub const EXT_QUIC_TRANSPORT_PARAMS: u16 = 57;
pub const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;

pub const SUITE_AES128_GCM_SHA256: u16 = 0x1301;
pub const SUITE_AES256_GCM_SHA384: u16 = 0x1302;
pub const SUITE_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const VERSION_TLS13: u16 = 0x0304;
const LEGACY_VERSION: u16 = 0x0303;
const X25519_SHARE_LEN: usize = 32;

pub const HYBRID_CLIENT_SHARE_LEN: usize = HYBRID_KEM_KEY_SIZE + X25519_SHARE_LEN; // 1216
pub const HYBRID_SERVER_SHARE_LEN: usize = HYBRID_KEM_CIPHER_SIZE + X25519_SHARE_LEN; // 1120

pub const ECH_NONCE_LEN: usize = 12;
pub const ECH_PAYLOAD_LENS: [usize; 4] = [144, 176, 208, 240];

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[inline]
pub fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

#[inline]
pub fn is_ech_payload_len(n: usize) -> bool {
    ECH_PAYLOAD_LENS.contains(&n)
}

#[inline]
pub fn tls_finished_len(suite: u16) -> usize {
    if suite == SUITE_AES256_GCM_SHA384 {
        4 + 48 + 1 + 16
    } else {
        4 + 32 + 1 + 16
    }
}

/// Builds an outer `encrypted_client_hello` extension body (HPKE HKDF-SHA256 / AES-128-GCM).
pub fn ech_body(config: u8, enc: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(1 + 2 + 2 + 1 + 2 + enc.len() + 2 + payload.len());
    b.push(0); // outer
    b.extend_from_slice(&0x0001u16.to_be_bytes());
    b.extend_from_slice(&0x0001u16.to_be_bytes());
    b.push(config);
    b.extend_from_slice(&(enc.len() as u16).to_be_bytes());
    b.extend_from_slice(enc);
    b.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    b.extend_from_slice(payload);
    b
}

pub fn parse_ech_body(b: &[u8]) -> Result<Vec<u8>, MimicError> {
    let mut r = Reader::new(b);
    if r.u8() != 0 {
        return Err(MimicError::NotOurs);
    }
    let _ = r.u16();
    let _ = r.u16();
    let _ = r.u8();
    let _ = r.vec16();
    let payload = r.vec16();
    if r.bad || !r.b.is_empty() {
        return Err(MimicError::NotOurs);
    }
    Ok(payload.to_vec())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub ext_type: u16,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyShare {
    pub group: u16,
    pub key: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ClientHello {
    pub version: u16,
    pub random: Vec<u8>,
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub compression: Vec<u8>,
    pub extensions: Vec<Extension>,
}

impl ClientHello {
    pub fn extension(&self, ext_type: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|e| e.ext_type == ext_type)
            .map(|e| e.data.as_slice())
    }

    pub fn server_name(&self) -> Option<String> {
        let d = self.extension(EXT_SERVER_NAME)?;
        let mut r = Reader::new(d);
        let mut list = Reader::new(r.vec16());
        while !list.b.is_empty() && !list.bad {
            let kind = list.u8();
            let name = list.vec16();
            if kind == 0 && !list.bad {
                return std::str::from_utf8(name).ok().map(String::from);
            }
        }
        None
    }

    pub fn key_shares(&self) -> Vec<KeyShare> {
        let Some(d) = self.extension(EXT_KEY_SHARE) else {
            return Vec::new();
        };
        let mut r = Reader::new(d);
        let mut list = Reader::new(r.vec16());
        let mut out = Vec::new();
        while !list.b.is_empty() {
            let g = list.u16();
            let k = list.vec16();
            if list.bad {
                return Vec::new();
            }
            out.push(KeyShare {
                group: g,
                key: k.to_vec(),
            });
        }
        out
    }

    pub fn supported_versions(&self) -> Vec<u16> {
        let Some(d) = self.extension(EXT_SUPPORTED_VERSIONS) else {
            return Vec::new();
        };
        if d.is_empty() || (d[0] as usize) != d.len() - 1 || !(d.len() - 1).is_multiple_of(2) {
            return Vec::new();
        }
        let mut out = Vec::with_capacity((d.len() - 1) / 2);
        let mut i = 1;
        while i + 1 < d.len() {
            out.push(u16::from_be_bytes([d[i], d[i + 1]]));
            i += 2;
        }
        out
    }

    pub fn hybrid_share(&self) -> Option<Vec<u8>> {
        self.key_shares()
            .into_iter()
            .find(|ks| ks.group == GROUP_X25519_MLKEM768 && ks.key.len() == HYBRID_CLIENT_SHARE_LEN)
            .map(|ks| ks.key)
    }

    pub fn x25519_share(&self) -> Option<Vec<u8>> {
        self.key_shares()
            .into_iter()
            .find(|ks| ks.group == GROUP_X25519 && ks.key.len() == X25519_SHARE_LEN)
            .map(|ks| ks.key)
    }

    pub fn marshal(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&self.version.to_be_bytes());
        body.extend_from_slice(&self.random);
        body.push(self.session_id.len() as u8);
        body.extend_from_slice(&self.session_id);
        body.extend_from_slice(&((2 * self.cipher_suites.len()) as u16).to_be_bytes());
        for &s in &self.cipher_suites {
            body.extend_from_slice(&s.to_be_bytes());
        }
        body.push(self.compression.len() as u8);
        body.extend_from_slice(&self.compression);
        let mut exts = Vec::new();
        for e in &self.extensions {
            exts.extend_from_slice(&e.ext_type.to_be_bytes());
            exts.extend_from_slice(&(e.data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&e.data);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut out = Vec::with_capacity(4 + body.len());
        out.push(1);
        out.push((body.len() >> 16) as u8);
        out.push((body.len() >> 8) as u8);
        out.push(body.len() as u8);
        out.extend_from_slice(&body);
        out
    }
}

pub fn parse_client_hello(b: &[u8]) -> Result<(ClientHello, usize), MimicError> {
    if b.len() < 4 || b[0] != 1 {
        return Err(MimicError::BadHello);
    }
    let n = ((b[1] as usize) << 16) | ((b[2] as usize) << 8) | (b[3] as usize);
    if n > b.len() - 4 {
        return Err(MimicError::BadHello);
    }
    let mut r = Reader::new(&b[4..4 + n]);
    let version = r.u16();
    let random = r.bytes(32);
    let session_id = r.vec8();
    let suites = r.vec16();
    let compression = r.vec8();
    let exts = r.vec16();
    if r.bad || !r.b.is_empty() || !suites.len().is_multiple_of(2) {
        return Err(MimicError::BadHello);
    }
    let mut cipher_suites = Vec::with_capacity(suites.len() / 2);
    for chunk in suites.chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    let mut er = Reader::new(exts);
    let mut extensions = Vec::new();
    while !er.b.is_empty() {
        let t = er.u16();
        let d = er.vec16();
        if er.bad {
            return Err(MimicError::BadHello);
        }
        extensions.push(Extension {
            ext_type: t,
            data: d.to_vec(),
        });
    }
    Ok((
        ClientHello {
            version,
            random: random.to_vec(),
            session_id: session_id.to_vec(),
            cipher_suites,
            compression: compression.to_vec(),
            extensions,
        },
        4 + n,
    ))
}

#[derive(Debug, Clone)]
pub struct ServerHello {
    pub random: Vec<u8>,
    pub session_id: Vec<u8>,
    pub suite: u16,
    pub extensions: Vec<Extension>,
}

#[derive(Debug, Clone)]
pub struct ServerHelloFill<'a> {
    pub random: [u8; 32],
    pub session_id: &'a [u8],
    pub suite: u16,
    pub group: u16,
    pub key_exchange: &'a [u8],
    pub ticket: bool,
}

impl ServerHello {
    pub fn marshal(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&LEGACY_VERSION.to_be_bytes());
        body.extend_from_slice(&self.random);
        body.push(self.session_id.len() as u8);
        body.extend_from_slice(&self.session_id);
        body.extend_from_slice(&self.suite.to_be_bytes());
        body.push(0); // compression
        let mut exts = Vec::new();
        for e in &self.extensions {
            exts.extend_from_slice(&e.ext_type.to_be_bytes());
            exts.extend_from_slice(&(e.data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&e.data);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut out = Vec::with_capacity(4 + body.len());
        out.push(2);
        out.push((body.len() >> 16) as u8);
        out.push((body.len() >> 8) as u8);
        out.push(body.len() as u8);
        out.extend_from_slice(&body);
        out
    }

    pub fn selected_version(&self) -> Option<u16> {
        let d = self.extension(EXT_SUPPORTED_VERSIONS)?;
        if d.len() != 2 {
            return None;
        }
        Some(u16::from_be_bytes([d[0], d[1]]))
    }

    pub fn server_key_share(&self) -> Option<KeyShare> {
        let d = self.extension(EXT_KEY_SHARE)?;
        if d.len() < 4 {
            return None;
        }
        let kl = u16::from_be_bytes([d[2], d[3]]) as usize;
        if kl != d.len() - 4 {
            return None;
        }
        Some(KeyShare {
            group: u16::from_be_bytes([d[0], d[1]]),
            key: d[4..].to_vec(),
        })
    }

    fn extension(&self, ext_type: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|e| e.ext_type == ext_type)
            .map(|e| e.data.as_slice())
    }
}

pub fn is_tls13_suite(s: u16) -> bool {
    matches!(
        s,
        SUITE_AES128_GCM_SHA256 | SUITE_AES256_GCM_SHA384 | SUITE_CHACHA20_POLY1305_SHA256
    )
}

fn check_share(group: u16, key: &[u8], from_client: bool) -> Result<(), MimicError> {
    match group {
        GROUP_X25519_MLKEM768 => {
            let want = if from_client {
                HYBRID_CLIENT_SHARE_LEN
            } else {
                HYBRID_SERVER_SHARE_LEN
            };
            if key.len() != want {
                return Err(MimicError::BadHello);
            }
            Ok(())
        }
        GROUP_X25519 => {
            if key.len() != X25519_SHARE_LEN {
                return Err(MimicError::BadHello);
            }
            Ok(())
        }
        _ => Err(MimicError::BadHello),
    }
}

pub fn build_server_hello(f: ServerHelloFill<'_>) -> Result<Vec<u8>, MimicError> {
    if !is_tls13_suite(f.suite) {
        return Err(MimicError::BadHello);
    }
    check_share(f.group, f.key_exchange, false)?;
    if f.random == HRR_RANDOM {
        return Err(MimicError::HelloRetryRequest);
    }
    let mut ks_data = Vec::with_capacity(4 + f.key_exchange.len());
    ks_data.extend_from_slice(&f.group.to_be_bytes());
    ks_data.extend_from_slice(&(f.key_exchange.len() as u16).to_be_bytes());
    ks_data.extend_from_slice(f.key_exchange);

    let mut extensions = vec![
        Extension {
            ext_type: EXT_SUPPORTED_VERSIONS,
            data: VERSION_TLS13.to_be_bytes().to_vec(),
        },
        Extension {
            ext_type: EXT_KEY_SHARE,
            data: ks_data,
        },
    ];
    if f.ticket {
        extensions.push(Extension {
            ext_type: EXT_PRE_SHARED_KEY,
            data: vec![0, 0],
        });
    }
    let sh = ServerHello {
        random: f.random.to_vec(),
        session_id: f.session_id.to_vec(),
        suite: f.suite,
        extensions,
    };
    Ok(sh.marshal())
}

pub fn parse_server_hello(b: &[u8]) -> Result<(ServerHello, usize), MimicError> {
    if b.len() < 4 || b[0] != 2 {
        return Err(MimicError::BadHello);
    }
    let n = ((b[1] as usize) << 16) | ((b[2] as usize) << 8) | (b[3] as usize);
    if n > b.len() - 4 {
        return Err(MimicError::BadHello);
    }
    let mut r = Reader::new(&b[4..4 + n]);
    let ver = r.u16();
    let rnd = r.bytes(32);
    let sid = r.vec8();
    let suite = r.u16();
    let comp = r.u8();
    let exts = r.vec16();
    if r.bad || !r.b.is_empty() || ver != LEGACY_VERSION || comp != 0 {
        return Err(MimicError::BadHello);
    }
    if rnd == HRR_RANDOM {
        return Err(MimicError::HelloRetryRequest);
    }
    let mut er = Reader::new(exts);
    let mut extensions = Vec::new();
    while !er.b.is_empty() {
        let t = er.u16();
        let d = er.vec16();
        if er.bad {
            return Err(MimicError::BadHello);
        }
        extensions.push(Extension {
            ext_type: t,
            data: d.to_vec(),
        });
    }
    Ok((
        ServerHello {
            random: rnd.to_vec(),
            session_id: sid.to_vec(),
            suite,
            extensions,
        },
        4 + n,
    ))
}

pub fn choose_suite(offered: &[u16]) -> Option<u16> {
    [
        SUITE_AES128_GCM_SHA256,
        SUITE_AES256_GCM_SHA384,
        SUITE_CHACHA20_POLY1305_SHA256,
    ]
    .into_iter()
    .find(|s| offered.contains(s))
}

pub fn choose_group(ch: &ClientHello) -> Option<u16> {
    ch.key_shares()
        .into_iter()
        .find(|ks| ks.group == GROUP_X25519_MLKEM768 && ks.key.len() == HYBRID_CLIENT_SHARE_LEN)
        .map(|ks| ks.group)
}

pub fn check_server_hello(ch: &ClientHello, sh: &ServerHello) -> Result<(), MimicError> {
    if sh.session_id != ch.session_id {
        return Err(MimicError::BadHello);
    }
    if !ch.cipher_suites.contains(&sh.suite) {
        return Err(MimicError::BadHello);
    }
    if sh.selected_version() != Some(VERSION_TLS13) {
        return Err(MimicError::BadHello);
    }
    if !ch.supported_versions().contains(&VERSION_TLS13) {
        return Err(MimicError::BadHello);
    }
    let ks = sh.server_key_share().ok_or(MimicError::BadHello)?;
    if !ch.key_shares().iter().any(|c| c.group == ks.group) {
        return Err(MimicError::BadHello);
    }
    check_share(ks.group, &ks.key, false)?;
    let mut seen = std::collections::HashSet::new();
    for e in &sh.extensions {
        if !seen.insert(e.ext_type) || ch.extension(e.ext_type).is_none() {
            return Err(MimicError::BadHello);
        }
    }
    Ok(())
}

// MARK: - Template

#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotKind {
    None,
    KeyShare,
    Sni,
    QuicParams,
    Ech,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReservedUse {
    None = 0,
    Suite = 1,
    Group = 2,
    Version = 3,
    SigAlg = 4,
    ExtFirst = 5,
    ExtLast = 6,
}

const RESERVED_USES: usize = 7;

#[derive(Clone)]
struct TmplExt {
    ext_type: u16,
    slot: SlotKind,
    fixed: Vec<u8>,
    reserved_at: Vec<usize>,
    reserved: ReservedUse,
    pin: i8, // -1 = first, +1 = last, 0 = shuffled
}

pub struct Fill<'a> {
    pub random: [u8; 32],
    pub session_id: &'a [u8],
    pub server_name: &'a str,
    pub hybrid_key: &'a [u8],
    pub x25519_key: &'a [u8],
    pub quic_params: &'a [u8],
    pub ech_payload: &'a [u8],
    pub ticket: Option<&'a [u8]>,
    pub early: bool,
}

pub struct Template {
    version: u16,
    session_id_len: usize,
    cipher_suites: Vec<u16>,
    compression: Vec<u8>,
    exts: Vec<TmplExt>,
    hybrid_group: u16,
    hybrid_len: usize,
    x25519_len: usize,
    reserved_key: Option<Vec<u8>>,
}

impl Template {
    pub fn new(raw: &[u8]) -> Result<Self, MimicError> {
        let (h, n) = parse_client_hello(raw)?;
        if n != raw.len() {
            return Err(MimicError::InvalidTemplate(
                "trailing bytes after ClientHello".into(),
            ));
        }
        let mut hybrid_group = 0u16;
        let mut hybrid_len = 0usize;
        let mut x25519_len = 0usize;
        let mut reserved_key = None;

        for (i, ks) in h.key_shares().into_iter().enumerate() {
            if ks.group == GROUP_X25519_MLKEM768 {
                hybrid_group = ks.group;
                hybrid_len = ks.key.len();
            } else if ks.group == GROUP_X25519 {
                x25519_len = ks.key.len();
            } else if is_grease(ks.group) && i == 0 {
                reserved_key = Some(ks.key);
            } else {
                return Err(MimicError::InvalidTemplate(
                    "unsupported key share group in capture".into(),
                ));
            }
        }
        if hybrid_group == 0 {
            return Err(MimicError::InvalidTemplate(
                "captured ClientHello has no hybrid key share".into(),
            ));
        }
        let ext_count = h.extensions.len();
        let mut exts = Vec::with_capacity(ext_count);
        for (i, e) in h.extensions.into_iter().enumerate() {
            let mut te = TmplExt {
                ext_type: e.ext_type,
                slot: SlotKind::None,
                fixed: Vec::new(),
                reserved_at: Vec::new(),
                reserved: ReservedUse::None,
                pin: 0,
            };
            match e.ext_type {
                EXT_KEY_SHARE => te.slot = SlotKind::KeyShare,
                EXT_SERVER_NAME => te.slot = SlotKind::Sni,
                EXT_QUIC_TRANSPORT_PARAMS => te.slot = SlotKind::QuicParams,
                EXT_ENCRYPTED_CLIENT_HELLO => te.slot = SlotKind::Ech,
                t if is_grease(t) => {
                    te.fixed = e.data;
                    if i == 0 {
                        te.reserved = ReservedUse::ExtFirst;
                        te.pin = -1;
                    } else if i == ext_count - 1 {
                        te.reserved = ReservedUse::ExtLast;
                        te.pin = 1;
                    } else {
                        return Err(MimicError::InvalidTemplate(
                            "reserved extension neither first nor last".into(),
                        ));
                    }
                }
                _ => {
                    match e.ext_type {
                        EXT_SUPPORTED_GROUPS => {
                            te.reserved = ReservedUse::Group;
                            te.reserved_at = reserved_in(&e.data, 2);
                        }
                        EXT_SUPPORTED_VERSIONS => {
                            te.reserved = ReservedUse::Version;
                            te.reserved_at = reserved_in(&e.data, 1);
                        }
                        EXT_SIGNATURE_ALGORITHMS => {
                            te.reserved = ReservedUse::SigAlg;
                            te.reserved_at = reserved_in(&e.data, 2);
                        }
                        _ => {}
                    }
                    te.fixed = e.data;
                }
            }
            exts.push(te);
        }

        Ok(Self {
            version: h.version,
            session_id_len: h.session_id.len(),
            cipher_suites: h.cipher_suites,
            compression: h.compression,
            exts,
            hybrid_group,
            hybrid_len,
            x25519_len,
            reserved_key,
        })
    }

    pub fn hybrid_key_len(&self) -> usize {
        self.hybrid_len
    }

    pub fn x25519_key_len(&self) -> usize {
        self.x25519_len
    }

    pub fn session_id_len(&self) -> usize {
        self.session_id_len
    }

    pub fn build(&self, f: Fill<'_>) -> Result<Vec<u8>, MimicError> {
        if f.hybrid_key.len() != self.hybrid_len
            || f.session_id.len() != self.session_id_len
            || f.x25519_key.len() != self.x25519_len
        {
            return Err(MimicError::InvalidArg("template fill length mismatch".into()));
        }
        let mut rng = rand::thread_rng();
        let order = self.draw_order(&mut rng);
        let rv = draw_reserved(&mut rng);
        Ok(self.build_with(f, &order, rv))
    }

    fn build_with(&self, f: Fill<'_>, order: &[usize], rv: [u16; RESERVED_USES]) -> Vec<u8> {
        let mut suites = self.cipher_suites.clone();
        for cs in &mut suites {
            if is_grease(*cs) {
                *cs = rv[ReservedUse::Suite as usize];
            }
        }
        let mut extensions = Vec::with_capacity(order.len());
        for &idx in order {
            let te = &self.exts[idx];
            let mut ext_type = te.ext_type;
            let data = match te.slot {
                SlotKind::Sni => build_sni(f.server_name),
                SlotKind::KeyShare => self.build_key_share(&f, rv[ReservedUse::Group as usize]),
                SlotKind::QuicParams => f.quic_params.to_vec(),
                SlotKind::Ech => f.ech_payload.to_vec(),
                SlotKind::None => {
                    if te.pin != 0 {
                        ext_type = rv[te.reserved as usize];
                    }
                    let mut body = te.fixed.clone();
                    if !te.reserved_at.is_empty() {
                        let val = rv[te.reserved as usize].to_be_bytes();
                        for &at in &te.reserved_at {
                            body[at] = val[0];
                            body[at + 1] = val[1];
                        }
                    }
                    body
                }
            };
            extensions.push(Extension { ext_type, data });
        }
        if f.early {
            let mut rng = rand::thread_rng();
            let pos = rng.gen_range(0..=extensions.len());
            extensions.insert(
                pos,
                Extension {
                    ext_type: EXT_EARLY_DATA,
                    data: Vec::new(),
                },
            );
        }
        if let Some(ticket) = f.ticket {
            extensions.push(Extension {
                ext_type: EXT_PRE_SHARED_KEY,
                data: offer_ticket(ticket),
            });
        }
        let ch = ClientHello {
            version: self.version,
            random: f.random.to_vec(),
            session_id: f.session_id.to_vec(),
            cipher_suites: suites,
            compression: self.compression.clone(),
            extensions,
        };
        ch.marshal()
    }

    fn draw_order(&self, rng: &mut impl Rng) -> Vec<usize> {
        let mut first = Vec::new();
        let mut free = Vec::new();
        let mut last = Vec::new();
        let mut psk = Vec::new();
        for (i, e) in self.exts.iter().enumerate() {
            if e.ext_type == EXT_PRE_SHARED_KEY {
                psk.push(i);
            } else if e.pin < 0 {
                first.push(i);
            } else if e.pin > 0 {
                last.push(i);
            } else {
                free.push(i);
            }
        }
        free.shuffle(rng);
        let mut out = Vec::with_capacity(self.exts.len());
        out.extend(first);
        out.extend(free);
        out.extend(last);
        out.extend(psk);
        out
    }

    fn build_key_share(&self, f: &Fill<'_>, reserved_group: u16) -> Vec<u8> {
        let mut list = Vec::new();
        let push_entry = |buf: &mut Vec<u8>, group: u16, key: &[u8]| {
            buf.extend_from_slice(&group.to_be_bytes());
            buf.extend_from_slice(&(key.len() as u16).to_be_bytes());
            buf.extend_from_slice(key);
        };
        if let Some(ref rk) = self.reserved_key {
            push_entry(&mut list, reserved_group, rk);
        }
        push_entry(&mut list, self.hybrid_group, f.hybrid_key);
        if self.x25519_len > 0 {
            push_entry(&mut list, GROUP_X25519, f.x25519_key);
        }
        let mut out = Vec::with_capacity(2 + list.len());
        out.extend_from_slice(&(list.len() as u16).to_be_bytes());
        out.extend_from_slice(&list);
        out
    }
}

fn draw_reserved(rng: &mut impl Rng) -> [u16; RESERVED_USES] {
    let mut v = [0u16; RESERVED_USES];
    for slot in &mut v {
        let b = ((rng.gen_range(0..16u16)) << 4) | 0x0a;
        *slot = (b << 8) | b;
    }
    if v[ReservedUse::ExtLast as usize] == v[ReservedUse::ExtFirst as usize] {
        v[ReservedUse::ExtLast as usize] ^= 0x1010;
    }
    v
}

fn reserved_in(body: &[u8], from: usize) -> Vec<usize> {
    let mut at = Vec::new();
    let mut i = from;
    while i + 1 < body.len() {
        let v = u16::from_be_bytes([body[i], body[i + 1]]);
        if is_grease(v) {
            at.push(i);
        }
        i += 2;
    }
    at
}

fn build_sni(name: &str) -> Vec<u8> {
    let nb = name.as_bytes();
    let entry_len = 1 + 2 + nb.len();
    let mut out = Vec::with_capacity(2 + entry_len);
    out.extend_from_slice(&(entry_len as u16).to_be_bytes());
    out.push(0);
    out.extend_from_slice(&(nb.len() as u16).to_be_bytes());
    out.extend_from_slice(nb);
    out
}

pub fn chrome_quic_template() -> &'static Template {
    static T: OnceLock<Template> = OnceLock::new();
    T.get_or_init(|| {
        let raw = decode_hex(QUIC_CLIENTHELLO_158_HEX).expect("valid chrome quic hex");
        Template::new(&raw).expect("valid chrome quic template")
    })
}

pub fn chrome_tls_template() -> &'static Template {
    static T: OnceLock<Template> = OnceLock::new();
    T.get_or_init(|| {
        let raw = decode_hex(TLS_CLIENTHELLO_158_HEX).expect("valid chrome tls hex");
        Template::new(&raw).expect("valid chrome tls template")
    })
}

const CHROME_PARAMS: &[(u64, &[u8])] = &[
    (0x01, &[0x80, 0x00, 0x75, 0x30]), // max_idle_timeout: 30s
    (0x03, &[0x45, 0xc0]),             // max_udp_payload_size: 1472
    (0x04, &[0x80, 0xf0, 0x00, 0x00]), // initial_max_data: 15 MiB
    (0x05, &[0x80, 0x60, 0x00, 0x00]), // initial_max_stream_data_bidi_local: 6 MiB
    (0x06, &[0x80, 0x60, 0x00, 0x00]), // initial_max_stream_data_bidi_remote
    (0x07, &[0x80, 0x60, 0x00, 0x00]), // initial_max_stream_data_uni
    (0x08, &[0x40, 0x64]),             // initial_max_streams_bidi: 100
    (0x09, &[0x40, 0x67]),             // initial_max_streams_uni: 103
    (0x0f, &[]),                       // initial_source_connection_id: empty
    (0x20, &[0x80, 0x01, 0x00, 0x00]), // max_datagram_frame_size: 65536
    (0x3128, b"ORIG"),                 // google_connection_options
];

/// Chrome 158 `quic_transport_parameters` extension body (`chrome.go:ChromeTransportParams`).
pub fn chrome_transport_params(rng: &mut impl Rng) -> Vec<u8> {
    let mut params: Vec<(u64, Vec<u8>)> = CHROME_PARAMS
        .iter()
        .map(|&(id, v)| (id, v.to_vec()))
        .collect();

    let grease = 0x0a0a_0a0au32 | (rng.gen::<u32>() & 0xf0f0_f0f0);
    let mut vi = Vec::with_capacity(12);
    vi.extend_from_slice(&1u32.to_be_bytes());
    if rng.gen_bool(0.5) {
        vi.extend_from_slice(&1u32.to_be_bytes());
        vi.extend_from_slice(&grease.to_be_bytes());
    } else {
        vi.extend_from_slice(&grease.to_be_bytes());
        vi.extend_from_slice(&1u32.to_be_bytes());
    }
    params.push((0x11, vi));

    const MAX_N: u64 = ((1u64 << 62) - 1 - 27) / 31;
    let g_len = rng.gen_range(0..=15usize);
    let mut g_val = vec![0u8; g_len];
    rng.fill(g_val.as_mut_slice());
    let g_id = 31u64 * rng.gen_range(0..=MAX_N) + 27;
    params.push((g_id, g_val));

    params.shuffle(rng);
    let mut out = Vec::new();
    for (id, val) in params {
        append_varint(&mut out, id, 0);
        append_varint(&mut out, val.len() as u64, 0);
        out.extend_from_slice(&val);
    }
    out
}

struct Reader<'a> {
    b: &'a [u8],
    bad: bool,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, bad: false }
    }

    fn bytes(&mut self, n: usize) -> &'a [u8] {
        if self.bad || n > self.b.len() {
            self.bad = true;
            return &[];
        }
        let (head, tail) = self.b.split_at(n);
        self.b = tail;
        head
    }

    fn u8(&mut self) -> u8 {
        self.bytes(1).first().copied().unwrap_or(0)
    }

    fn u16(&mut self) -> u16 {
        let v = self.bytes(2);
        if v.len() == 2 {
            u16::from_be_bytes([v[0], v[1]])
        } else {
            0
        }
    }

    fn vec8(&mut self) -> &'a [u8] {
        let n = self.u8() as usize;
        self.bytes(n)
    }

    fn vec16(&mut self) -> &'a [u8] {
        let n = self.u16() as usize;
        self.bytes(n)
    }
}

fn offer_ticket(ticket: &[u8]) -> Vec<u8> {
    let mut age = [0u8; 4];
    let mut binder = [0u8; 32];
    let mut rng = rand::thread_rng();
    rng.fill(&mut age);
    rng.fill(&mut binder);
    let mut b = Vec::with_capacity(2 + 2 + ticket.len() + 4 + 2 + 1 + 32);
    b.extend_from_slice(&((2 + ticket.len() + age.len()) as u16).to_be_bytes());
    b.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
    b.extend_from_slice(ticket);
    b.extend_from_slice(&age);
    b.extend_from_slice(&((1 + binder.len()) as u16).to_be_bytes());
    b.push(binder.len() as u8);
    b.extend_from_slice(&binder);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome158_quic_and_tls_templates_roundtrip() {
        let quic_raw = decode_hex(QUIC_CLIENTHELLO_158_HEX).unwrap();
        assert_eq!(quic_raw.len(), 1913);
        let (qch, qn) = parse_client_hello(&quic_raw).unwrap();
        assert_eq!(qn, quic_raw.len());
        assert_eq!(qch.marshal(), quic_raw);

        let qt = chrome_quic_template();
        assert_eq!(qt.hybrid_key_len(), 1216);
        assert_eq!(qt.x25519_key_len(), 32);
        assert_eq!(qt.session_id_len(), 0);
        let mut rng = rand::thread_rng();
        let built_q = qt
            .build(Fill {
                random: [0x11; 32],
                session_id: &[],
                server_name: "www.cloudflare.com",
                hybrid_key: &[0x22; 1216],
                x25519_key: &[0x33; 32],
                quic_params: &chrome_transport_params(&mut rng),
                ech_payload: &ech_body(0x05, &[0x44; 32], &[0x55; 176]),
                ticket: Some(&[0x77; 192]),
                early: true,
            })
            .unwrap();
        let (parsed_q, pn) = parse_client_hello(&built_q).unwrap();
        assert_eq!(pn, built_q.len());
        assert_eq!(parsed_q.server_name().as_deref(), Some("www.cloudflare.com"));
        assert_eq!(choose_group(&parsed_q), Some(GROUP_X25519_MLKEM768));
        assert_eq!(choose_suite(&parsed_q.cipher_suites), Some(SUITE_AES128_GCM_SHA256));
        assert!(parsed_q.extension(EXT_EARLY_DATA).is_some());
        assert_eq!(parsed_q.extensions.last().unwrap().ext_type, EXT_PRE_SHARED_KEY);

        let tls_raw = decode_hex(TLS_CLIENTHELLO_158_HEX).unwrap();
        assert_eq!(tls_raw.len(), 1912);
        let (tch, tn) = parse_client_hello(&tls_raw).unwrap();
        assert_eq!(tn, tls_raw.len());
        assert_eq!(tch.marshal(), tls_raw);

        let tt = chrome_tls_template();
        assert_eq!(tt.hybrid_key_len(), 1216);
        assert_eq!(tt.x25519_key_len(), 32);
        assert_eq!(tt.session_id_len(), 32);
        let built_t = tt
            .build(Fill {
                random: [0x11; 32],
                session_id: &[0x99; 32],
                server_name: "www.cloudflare.com",
                hybrid_key: &[0x22; 1216],
                x25519_key: &[0x33; 32],
                quic_params: &[],
                ech_payload: &ech_body(0x07, &[0x44; 32], &[0x55; 144]),
                ticket: None,
                early: false,
            })
            .unwrap();
        let (parsed_t, ptn) = parse_client_hello(&built_t).unwrap();
        assert_eq!(ptn, built_t.len());
        assert_eq!(parsed_t.session_id.len(), 32);
        assert_eq!(parsed_t.server_name().as_deref(), Some("www.cloudflare.com"));
        assert!(is_grease(parsed_t.extensions.first().unwrap().ext_type));
        assert!(is_grease(parsed_t.extensions.last().unwrap().ext_type));
    }
}
