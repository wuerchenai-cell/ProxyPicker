using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace ProxyPicker.Platform.Windows
{
    /// <summary>
    /// Windows DPAPI 当前用户加密保险箱 + 跨机换账户带口令完整性校验迁移包（PBKDF2-HMAC-SHA256 + AES-256-CBC + HMAC-SHA256）：
    /// - 本机使用与既有版本 100% 兼容的 DPAPI 熵值无损读取 static_vault_v3.dat / static_proxy.dat；
    /// - 跨机/换账户迁移采用独立强口令派生的加密密钥 + MAC 密钥，解包前常量时间校验完整性，防错口令与篡改。
    /// </summary>
    public static class DpapiCryptoVault
    {
        static readonly byte[] SharedEntropy = Encoding.UTF8.GetBytes("ProxyPicker.StaticProxy.DPAPI.v1");
        static readonly byte[] PortableMagic = Encoding.ASCII.GetBytes("PPVK1");
        const int SaltLen = 16;
        const int IvLen = 16;
        const int MacLen = 32;
        const int Pbkdf2Iterations = 100000;

        public static byte[] ProtectForCurrentUser(byte[] plainBytes)
        {
            return ProtectedData.Protect(plainBytes ?? new byte[0], SharedEntropy, DataProtectionScope.CurrentUser);
        }

        public static byte[] UnprotectForCurrentUser(byte[] cipherBytes)
        {
            return ProtectedData.Unprotect(cipherBytes, SharedEntropy, DataProtectionScope.CurrentUser);
        }

        /// <summary>生成可跨机/换账户安全迁移的带口令校验加密包（绝不含明文凭据）。</summary>
        public static byte[] ExportPortableEncrypted(byte[] plainBytes, string passphrase)
        {
            if (string.IsNullOrEmpty(passphrase) || passphrase.Length < 4)
                throw new ArgumentException("迁移口令长度至少 4 位");

            byte[] salt = new byte[SaltLen];
            byte[] iv = new byte[IvLen];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(salt);
                rng.GetBytes(iv);
            }

            byte[] encKey, macKey;
            DeriveKeys(passphrase, salt, out encKey, out macKey);

            byte[] cipher;
            using (var aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = encKey;
                aes.IV = iv;
                using (var ms = new MemoryStream())
                using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                {
                    byte[] data = plainBytes ?? new byte[0];
                    cs.Write(data, 0, data.Length);
                    cs.FlushFinalBlock();
                    cipher = ms.ToArray();
                }
            }

            using (var outMs = new MemoryStream())
            {
                outMs.Write(PortableMagic, 0, PortableMagic.Length);
                outMs.Write(salt, 0, salt.Length);
                outMs.Write(iv, 0, iv.Length);
                outMs.Write(cipher, 0, cipher.Length);
                byte[] headerAndCipher = outMs.ToArray();

                using (var hmac = new HMACSHA256(macKey))
                {
                    byte[] mac = hmac.ComputeHash(headerAndCipher);
                    outMs.Write(mac, 0, mac.Length);
                }
                return outMs.ToArray();
            }
        }

        /// <summary>验签并解密跨机迁移包：任何格式错误、篡改或错口令均拒绝解密且绝不产出脏数据。</summary>
        public static bool TryImportPortableEncrypted(byte[] blob, string passphrase, out byte[] plainBytes, out string error)
        {
            plainBytes = null;
            error = "";
            int minLen = PortableMagic.Length + SaltLen + IvLen + 16 + MacLen;
            if (blob == null || blob.Length < minLen)
            {
                error = "加密包损坏或长度不完整";
                return false;
            }
            if (string.IsNullOrEmpty(passphrase))
            {
                error = "迁移口令不能为空";
                return false;
            }

            for (int i = 0; i < PortableMagic.Length; i++)
            {
                if (blob[i] != PortableMagic[i])
                {
                    error = "不是有效的 ProxyPicker 加密迁移包";
                    return false;
                }
            }

            int payloadLen = blob.Length - MacLen;
            byte[] salt = new byte[SaltLen];
            byte[] iv = new byte[IvLen];
            Buffer.BlockCopy(blob, PortableMagic.Length, salt, 0, SaltLen);
            Buffer.BlockCopy(blob, PortableMagic.Length + SaltLen, iv, 0, IvLen);

            byte[] encKey, macKey;
            DeriveKeys(passphrase, salt, out encKey, out macKey);

            byte[] expectedMac;
            using (var hmac = new HMACSHA256(macKey))
                expectedMac = hmac.ComputeHash(blob, 0, payloadLen);

            int diff = 0;
            for (int i = 0; i < MacLen; i++)
                diff |= expectedMac[i] ^ blob[payloadLen + i];
            if (diff != 0)
            {
                error = "口令错误或迁移包已被篡改损坏（完整性校验未通过）";
                return false;
            }

            try
            {
                int cipherOffset = PortableMagic.Length + SaltLen + IvLen;
                int cipherLen = payloadLen - cipherOffset;
                using (var aes = Aes.Create())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    aes.Key = encKey;
                    aes.IV = iv;
                    using (var ms = new MemoryStream(blob, cipherOffset, cipherLen))
                    using (var cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Read))
                    using (var outMs = new MemoryStream())
                    {
                        cs.CopyTo(outMs);
                        plainBytes = outMs.ToArray();
                        return true;
                    }
                }
            }
            catch (Exception ex)
            {
                error = "解密迁移包失败：" + ex.Message;
                return false;
            }
        }

        static void DeriveKeys(string passphrase, byte[] salt, out byte[] encKey, out byte[] macKey)
        {
            using (var pbkdf2 = new Rfc2898DeriveBytes(passphrase, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256))
            {
                encKey = pbkdf2.GetBytes(32);
                macKey = pbkdf2.GetBytes(32);
            }
        }
    }
}
