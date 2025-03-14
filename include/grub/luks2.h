/* luks2.h - On disk structures for LUKS2. */
/*
 *  GRUB  --  GRand Unified Bootloader
 *  Copyright (C) 2006,2007  Free Software Foundation, Inc.
 *
 *  GRUB is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  GRUB is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with GRUB.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef GRUB_LUKS2_H
#define GRUB_LUKS2_H	1

#include <grub/disk.h>
#include <grub/err.h>

enum grub_luks2_kdf_type
{
  LUKS2_KDF_TYPE_ARGON2I,
  LUKS2_KDF_TYPE_PBKDF2
};
typedef enum grub_luks2_kdf_type grub_luks2_kdf_type_t;

struct grub_luks2_keyslot
{
  /* The integer key to the associative array of keyslots. */
  grub_uint64_t idx;
  grub_int64_t key_size;
  grub_int64_t priority;
  struct
  {
    const char	  *encryption;
    grub_uint64_t offset;
    grub_uint64_t size;
    grub_int64_t  key_size;
  } area;
  struct
  {
    const char	 *hash;
    grub_int64_t stripes;
  } af;
  struct
  {
    grub_luks2_kdf_type_t type;
    const char		  *salt;
    union
    {
      struct
      {
	grub_int64_t time;
	grub_int64_t memory;
	grub_int64_t cpus;
      } argon2i;
      struct
      {
	const char   *hash;
	grub_int64_t iterations;
      } pbkdf2;
    } u;
  } kdf;
};
typedef struct grub_luks2_keyslot grub_luks2_keyslot_t;

struct grub_luks2_segment
{
  grub_uint64_t idx;
  grub_uint64_t offset;
  const char	*size;
  const char	*encryption;
  grub_int64_t	sector_size;
};
typedef struct grub_luks2_segment grub_luks2_segment_t;

struct grub_luks2_digest
{
  grub_uint64_t idx;
  /* Both keyslots and segments are interpreted as bitfields here */
  grub_uint64_t	keyslots;
  grub_uint64_t	segments;
  const char	*salt;
  const char	*digest;
  const char	*hash;
  grub_int64_t	iterations;
};
typedef struct grub_luks2_digest grub_luks2_digest_t;


enum grub_luks2_token_type
{
  LUKS2_TOKEN_TYPE_NONE,
  LUKS2_TOKEN_TYPE_SYSTEMD_TPM2
};

typedef enum grub_luks2_token_type grub_luks2_token_type_t;

enum grub_luks2_token_systemd_tpm2_algo_type
{
  LUKS2_TOKEN_SYSTEMD_TPM2_ALGO_TYPE_ECC,
  LUKS2_TOKEN_SYSTEMD_TPM2_ALGO_TYPE_RSA
};

typedef enum grub_luks2_token_systemd_tpm2_algo_type grub_luks2_token_systemd_tpm2_algo_type_t;

enum grub_luks2_token_systemd_tpm2_pcr_bank_type
{
  LUKS2_TOKEN_SYSTEMD_TPM2_PCR_BANK_TYPE_SHA256,
  LUKS2_TOKEN_SYSTEMD_TPM2_PCR_BANK_TYPE_SHA1
};

typedef enum grub_luks2_token_systemd_tpm2_pcr_bank_type grub_luks2_token_systemd_tpm2_pcr_bank_type_t;

struct grub_luks2_token
{
  grub_uint64_t idx;
  grub_luks2_token_type_t type;
  grub_uint64_t	keyslots;
  union
  {
    struct
    {
      grub_uint32_t pcr_mask;
      grub_luks2_token_systemd_tpm2_pcr_bank_type_t pcr_bank;
      grub_luks2_token_systemd_tpm2_algo_type_t primary_alg;
      const char *base64_blob;
      const char *hex_policy_hash;
      const char *base64_srk;
    } systemd_tpm2;
  } u;
};
typedef struct grub_luks2_token grub_luks2_token_t;

typedef void (*luks2_iterate_fct_t)(grub_luks2_keyslot_t *k, grub_luks2_digest_t *d, grub_luks2_segment_t *s, grub_luks2_token_t *t);

#define LUKS2_ITERATE_FLAGS_NONE 0
#define LUKS2_ITERATE_FLAGS_WITH_TOKEN 1 << 0

extern grub_err_t
luks2_iterate_keyslot(grub_disk_t source, grub_uint32_t flags, luks2_iterate_fct_t fct);

#endif /* ! GRUB_LUKS2_H */