import tempfile, unittest
from pathlib import Path
from crypto_module.symmetric import generate_key, encrypt_bytes, decrypt_bytes
from crypto_module.asymmetric import generate_keys, sign_file, verify_file
from crypto_module.hybrid import encrypt_file as hybrid_encrypt, decrypt_file as hybrid_decrypt

class CryptoTests(unittest.TestCase):
    def test_aes_gcm_roundtrip(self):
        key=generate_key(); data=b'hello GCM'; self.assertEqual(decrypt_bytes(encrypt_bytes(data,key,'gcm'),key),data)
    def test_aes_cbc_hmac_roundtrip(self):
        key=generate_key(); data=b'hello CBC HMAC'; self.assertEqual(decrypt_bytes(encrypt_bytes(data,key,'cbc'),key),data)
    def test_tamper_rejected(self):
        key=generate_key(); blob=bytearray(encrypt_bytes(b'secret',key)); blob[-1]^=1
        with self.assertRaises(ValueError): decrypt_bytes(bytes(blob),key)
    def test_hybrid_roundtrip_and_signature(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); source=root/'in.txt'; source.write_bytes(b'hello hybrid')
            priv=root/'priv.pem'; pub=root/'pub.pem'; sig=root/'sig'; enc=root/'enc'; dec=root/'dec'
            generate_keys(str(priv),str(pub),'test-password',2048)
            hybrid_encrypt(str(pub),str(source),str(enc)); hybrid_decrypt(str(priv),'test-password',str(enc),str(dec))
            self.assertEqual(dec.read_bytes(),source.read_bytes())
            sign_file(str(priv),'test-password',str(source),str(sig))
            self.assertTrue(verify_file(str(pub),str(source),str(sig)))
            source.write_bytes(b'tampered')
            self.assertFalse(verify_file(str(pub),str(source),str(sig)))

if __name__=='__main__': unittest.main()
