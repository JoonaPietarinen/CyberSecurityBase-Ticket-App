import hashlib

from django.contrib.auth.hashers import BasePasswordHasher, mask_hash
from django.utils.crypto import constant_time_compare


class UnsaltedMD5PasswordHasher(BasePasswordHasher):
    """
    Intentionally insecure password hasher for FLAW 2 (A02:2021 - Cryptographic Failures).

    Hashes passwords with plain MD5 and no salt. Kept as a secondary fallback in FIX 2
    so existing users can still log in and have their hashes automatically upgraded to PBKDF2.
    """

    algorithm = 'unsalted_md5'

    def salt(self):
        return ''

    def encode(self, password, salt):
        if password is None:
            raise TypeError('password must be provided.')
        digest = hashlib.md5(password.encode('utf-8')).hexdigest()
        return f'{self.algorithm}$${digest}'

    def decode(self, encoded):
        algorithm, empty_salt, digest = encoded.split('$', 2)
        if algorithm != self.algorithm:
            raise ValueError(f'Unexpected algorithm: {algorithm}')
        return {
            'algorithm': algorithm,
            'salt': empty_salt or None,
            'hash': digest,
        }

    def verify(self, password, encoded):
        encoded_2 = self.encode(password, '')
        return constant_time_compare(encoded, encoded_2)

    def safe_summary(self, encoded):
        decoded = self.decode(encoded)
        return {
            'algorithm': decoded['algorithm'],
            'hash': mask_hash(decoded['hash'], show=3),
        }

    def harden_runtime(self, password, encoded):
        pass
