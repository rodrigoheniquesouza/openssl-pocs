# OpenSSL Security Proof of Concepts

Este repositório contém Provas de Conceito (PoCs) para vulnerabilidades de segurança descobertas no OpenSSL durante pesquisa independente.

## Findings Descobertos

### Finding #2 - PVK RSA Missing BN_FLG_CONSTTIME
- **Arquivo**: `finding2_pvk_rsa_consttime.c`
- **Status**: Corrigido (PR #31692)
- **Descrição**: Durante importação de chaves PVK, os componentes privados do RSA não tinham `BN_FLG_CONSTTIME`, permitindo ataques de canal lateral.
- **Compilar**: `gcc -o finding2 finding2_pvk_rsa_consttime.c -lcrypto -lssl`
- **Executar**: `./finding2 chave.pvk`

### Finding #3 - Miller-Rabin Primality Side-Channel
- **Arquivo**: `finding3_miller_rabin.c`
- **Status**: Corrigido (PR #31693)
- **Descrição**: O teste de primalidade Miller-Rabin usava `BN_mod_exp_mont` sem constant-time, vazando bits dos primos durante geração de chaves RSA.
- **Compilar**: `gcc -o finding3 finding3_miller_rabin.c -lcrypto -lssl`
- **Executar**: `./finding3 512`

### Finding #4 - RSA Blinding Fallback Non-Constant-Time
- **Arquivo**: `finding4_rsa_blinding.c`
- **Status**: Corrigido (PR #31694)
- **Descrição**: O caminho de fallback no `BN_BLINDING_create_param` usava `BN_mod_exp` sem constant-time, expondo o fator de blinding.
- **Compilar**: `gcc -o finding4 finding4_rsa_blinding.c -lcrypto -lssl`
- **Executar**: `./finding4`

### Finding #5 - CMS_decrypt Timing Oracle (Bleichenbacher)
- **Arquivo**: `finding5_cms_timing.c`
- **Status**: Corrigido pelo OpenSSL (CVE-2026-42768)
- **Descrição**: `CMS_decrypt` tinha um timing oracle que permitia ataques Bleichenbacher.
- **Compilar**: `gcc -o finding5 finding5_cms_timing.c -lcrypto -lssl`
- **Executar**: `./finding5 cert1.pem key1.pem cert2.pem key2.pem`

## Compilar Todos de Uma Vez

```bash
make all
Detalhes Técnicos
OpenSSL Versões Afetadas: 3.0.x, 3.2.x, 3.6.x, 4.0.x (anteriores ao patch)

Versões Corrigidas: 3.4.6, 3.5.7, 3.6.3, 4.0.1 (Finding #5)

PRs de Correção: #31692, #31693, #31694

Referências
Pull Request #31692

Pull Request #31693

Pull Request #31694

CVE-2026-42768

Agradecimentos
Agradecimentos especiais a Tomas Mraz e à equipe do OpenSSL pela revisão e orientação durante o processo de submissão.

Autor: Rodrigo Henrique de Souza
E-mail: gatofladigo1@gmail.com
Data: Junho 2026
