# DANH MỤC TÀI LIỆU THAM KHẢO GỐC (CHUẨN TRÍCH DẪN IEEE)

Tài liệu này tổng hợp sẵn các nguồn chuẩn chính thức (RFC, NIST, FIPS, tài liệu thư viện) để cả nhóm dùng chung khi viết Chương 2 (Cơ sở lý thuyết) và mục Tài liệu tham khảo cuối báo cáo.

---

## Danh sách trích dẫn chuẩn IEEE

- **[1]** A. Langley, M. Hamburg, and S. Turner, *"Elliptic Curves for Security,"* RFC 7748, Internet Engineering Task Force (IETF), Jan. 2016. [Online]. Available: https://datatracker.ietf.org/doc/html/rfc7748
  - *Dùng cho:* Cơ sở lý thuyết đường cong Curve25519 và thỏa thuận khóa X25519 (ECDH).

- **[2]** H. Krawczyk and P. Eronen, *"HMAC-based Extract-and-Expand Key Derivation Function (HKDF),"* RFC 5869, Internet Engineering Task Force (IETF), May 2010. [Online]. Available: https://datatracker.ietf.org/doc/html/rfc5869
  - *Dùng cho:* Cơ chế dẫn xuất khóa HKDF-SHA256, vai trò của `salt` và `info` (context separation / phân tách khóa).

- **[3]** K. Moriarty, B. Kaliski, J. Jonsson, and A. Rusch, *"PKCS #1: RSA Cryptography Specifications Version 2.2,"* RFC 8017, Internet Engineering Task Force (IETF), Nov. 2016. [Online]. Available: https://datatracker.ietf.org/doc/html/rfc8017
  - *Dùng cho:* Lược đồ mã hóa bất đối xứng có đệm RSA-OAEP và lý do không sử dụng RSA thô.

- **[4]** M. Dworkin, *"Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,"* NIST Special Publication 800-38D, National Institute of Standards and Technology, Nov. 2007. [Online]. Available: https://doi.org/10.6028/NIST.SP.800-38D
  - *Dùng cho:* Cấu trúc AES-256-GCM, yêu cầu duy nhất của Nonce 96-bit, dữ liệu liên kết (AAD) và thẻ xác thực 128-bit.

- **[5]** D. McGrew, *"An Interface and Algorithms for Authenticated Encryption,"* RFC 5116, Internet Engineering Task Force (IETF), Jan. 2008. [Online]. Available: https://datatracker.ietf.org/doc/html/rfc5116
  - *Dùng cho:* Khái niệm tổng quát về mã hóa có xác thực kèm dữ liệu liên kết (AEAD) và nguyên tắc xác minh trước khi giải mã/sử dụng bản rõ.

- **[6]** S. Josefsson and I. Liusvaara, *"Edwards-Curve Digital Signature Algorithm (EdDSA),"* RFC 8032, Internet Engineering Task Force (IETF), Jan. 2017. [Online]. Available: https://datatracker.ietf.org/doc/html/rfc8032
  - *Dùng cho:* Cơ chế chữ ký số Ed25519 dùng để xác thực danh tính người gửi gói tin.

- **[7]** R. Barnes, K. Bhargavan, B. Lipp, and C. Wood, *"Hybrid Public Key Encryption,"* RFC 9180, Internet Engineering Task Force (IETF), Feb. 2022. [Online]. Available: https://datatracker.ietf.org/doc/html/rfc9180
  - *Dùng cho:* Chuẩn kiến trúc hệ mã lai hiện đại (KEM + KDF + AEAD) làm cơ sở đối chiếu thiết kế.

- **[8]** National Institute of Standards and Technology (NIST), *"Secure Hash Standard (SHS),"* FIPS PUB 180-4, Aug. 2015. [Online]. Available: https://doi.org/10.6028/NIST.FIPS.180-4
  - *Dùng cho:* Hàm băm SHA-256 dùng tính dấu vân tay khóa công khai (fingerprint) và kiểm tra toàn vẹn tệp sau giải mã.

- **[9]** E. Barker, *"Recommendation for Key Management: Part 1 – General,"* NIST Special Publication 800-57 Part 1 Rev. 5, National Institute of Standards and Technology, May 2020. [Online]. Available: https://doi.org/10.6028/NIST.SP.800-57pt1r5
  - *Dùng cho:* Cơ sở quy đổi mức độ an toàn tương đương (128-bit security: AES-128/256, X25519 ≈ 256-bit ECC, RSA-3072).

- **[10]** Python Cryptographic Authority (PyCA), *"Cryptography Library Documentation."* [Online]. Available: https://cryptography.io/en/latest/ (Accessed: Dec. 2026).
  - *Dùng cho:* Tài liệu kỹ thuật API mức cao dùng trong cài đặt nguyên mẫu.

- **[11]** OpenSSL Software Foundation, *"OpenSSL Documentation — Command Line Utilities and libcrypto."* [Online]. Available: https://docs.openssl.org/ (Accessed: Dec. 2026).
  - *Dùng cho:* Cơ sở thực hiện kiểm tra chéo định dạng khóa PEM và các phép toán mật mã chuẩn.

---

## Hướng dẫn trích dẫn nhanh trong báo cáo Word
- Khi nhắc đến thuật toán trong bài, đặt số trích dẫn trong ngoặc vuông theo thứ tự xuất hiện, ví dụ: *"Cơ chế trao đổi khóa sử dụng đường cong Curve25519 theo chuẩn RFC 7748 [1] kết hợp hàm dẫn xuất khóa HKDF-SHA256 [2]..."*
- Phải trích dẫn đầy đủ tất cả tài liệu có trong danh mục (không để tài liệu thừa không được nhắc trong thân bài).
