# RSA Keys for Unit Tests

Below are the commands used to generate public and private RSA keys
for unit testing.

## Generate RSA keys

    openssl genpkey -out private_key.pem -algorithm RSA &&
    openssl rsa -in private_key.pem -pubout -out public_key.pem

## Generate RSASSA-PSS keys

Without parameters, the key may be used with any RSASSA-PSS parameters:

    openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 -out rsassa_pss_private_key.pem &&
    openssl pkey -in rsassa_pss_private_key.pem -pubout -out rsassa_pss_public_key.pem

With parameters, restricted to SHA-256, MGF1 with SHA-256 and a salt of at least 32 octets:

    openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_pss_keygen_md:sha256 \
        -pkeyopt rsa_pss_keygen_mgf1_md:sha256 -pkeyopt rsa_pss_keygen_saltlen:32 \
        -out rsassa_pss_params_private_key.pem &&
    openssl pkey -in rsassa_pss_params_private_key.pem -pubout -out rsassa_pss_params_public_key.pem

## Sign with the RSASSA-PSS key

The signature of the text `RSASSA-PSS signature by OpenSSL` with the key without parameters, SHA-256, MGF1 with
SHA-256 and a salt of 32 octets, written in hexadecimal:

    printf '%s' 'RSASSA-PSS signature by OpenSSL' |
        openssl dgst -sha256 -sign rsassa_pss_private_key.pem -sigopt rsa_pss_saltlen:32 -sigopt rsa_mgf1_md:sha256 |
        xxd -p | tr -d '\n' > rsassa_pss_signature.sig && echo >> rsassa_pss_signature.sig
