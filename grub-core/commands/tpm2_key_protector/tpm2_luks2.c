/*
 *  GRUB  --  GRand Unified Bootloader
 *  Copyright (C) 2024 Free Software Foundation, Inc.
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

#include "tpm2_luks2.h"

#include <grub/list.h>
#include <grub/misc.h>
#include <grub/mm.h>
#include <grub/luks2.h>

#include <tss2_buffer.h>
#include <tss2_mu.h>
#include <tss2_iesys.h>

#include "tpm2.h"
#include "tpm2srk.h"

static grub_err_t
tpm2_luks2_unmarshal_raw (const void *sealed_key,
			      grub_size_t sealed_key_size,
			      tpm2_sealed_key_t *sk)
{
  struct grub_tpm2_buffer buf;

  grub_tpm2_buffer_init (&buf);
  if (sealed_key_size > buf.cap)
    return grub_error (GRUB_ERR_BAD_ARGUMENT, N_("sealed key larger than %llu bytes"), (unsigned long long)buf.cap);

  grub_memcpy (buf.data, sealed_key, sealed_key_size);
  buf.size = sealed_key_size;

  grub_Tss2_MU_TPM2B_PRIVATE_Unmarshal (&buf, &sk->private);
  grub_Tss2_MU_TPM2B_PUBLIC_Unmarshal (&buf, &sk->public);

  if (buf.error != 0)
    return grub_error (GRUB_ERR_BAD_ARGUMENT, N_("malformed TPM wire key file"));

  return GRUB_ERR_NONE;
}

static grub_err_t
tpm2_luks2_unmarshal_srk (const void *srk,
			      grub_size_t srk_size,
			      TPM_IESYS_RESOURCE_t *rsrc)
{
  struct grub_tpm2_buffer buf;

  grub_tpm2_buffer_init (&buf);
  if (srk_size > buf.cap)
    return grub_error (GRUB_ERR_BAD_ARGUMENT, N_("srk larger than %llu bytes"), (unsigned long long)buf.cap);

  grub_memcpy (buf.data, srk, srk_size);
  buf.size = srk_size;

  grub_Tss2_IESYS_RESOURCE_Unmarshal(&buf, rsrc);

  if (buf.error != 0)
    return grub_error (GRUB_ERR_BAD_ARGUMENT, N_("malformed TPM wire key file"));

  return GRUB_ERR_NONE;
}

static grub_err_t
tpm2_luks2_make_pcr_session(TPMI_SH_AUTH_SESSION_t session, grub_uint32_t pcr_mask, grub_uint16_t pcr_bank, TPM2B_DIGEST_t *digest)
{
  grub_uint16_t i;

  TPM_RC_t rc;
  TPM2B_DIGEST_t pcr_digest = {0};
  TPM2B_DIGEST_t policy_digest = {0};
  TPML_PCR_SELECTION_t pcr_sel = {
        .count = 1,
        .pcrSelections = {
                {
                .hash = 0,
                .sizeOfSelect = 3,
                .pcrSelect = {0}
                },
        }
  };

  /* Specify the bank */
  if (pcr_bank == LUKS2_TOKEN_SYSTEMD_TPM2_PCR_BANK_TYPE_SHA256)
    {
      pcr_sel.pcrSelections[0].hash = TPM_ALG_SHA256;
    }
  else if (LUKS2_TOKEN_SYSTEMD_TPM2_PCR_BANK_TYPE_SHA1)
    {
      pcr_sel.pcrSelections[0].hash = TPM_ALG_SHA1;
    }
  else
    {
      return GRUB_ERR_BAD_ARGUMENT;
    }

  /*  Convert PCR mask to PCR selection */
  for(i = 0; i < TPM_MAX_PCRS; ++i)
    if ((pcr_mask & (1 << i)) != 0)
      TPMS_PCR_SELECTION_SelectPCR (&pcr_sel.pcrSelections[0], i);

  /* PCR Policy */
  rc = grub_tpm2_policypcr (session, NULL, &pcr_digest, &pcr_sel, NULL);
  if (rc != TPM_RC_SUCCESS)
    {
        return grub_error (GRUB_ERR_BAD_DEVICE, "Failed to submit PCR policy (TPM2_PolicyPCR: 0x%x).", rc);
    }

  /* Retrieve Policy Digest */
  rc = grub_tpm2_policygetdigest (session, NULL, &policy_digest, NULL);
  if (rc != TPM_RC_SUCCESS)
    {
      return grub_error (GRUB_ERR_BAD_DEVICE, "failed to get policy digest (TPM2_PolicyGetDigest: 0x%x).", rc);
    }

  *digest = policy_digest;
  return GRUB_ERR_NONE;
}

grub_err_t
tpm2_luks2_acquire_luks2_key(
                grub_uint32_t pcr_mask,
                grub_uint16_t pcr_bank,
                grub_uint16_t primary_alg,
                const void *key_data,
                grub_size_t key_data_size,
                const void *policy_hash,
                grub_size_t policy_hash_size,
                const void *srk_data,
                grub_size_t srk_data_size,
                void **ret_decrypted_key,
                grub_size_t *ret_decrypted_key_size) {

  tpm2_sealed_key_t sk;
  grub_srk_type_t srk_type;

  grub_err_t err;
  grub_uint8_t *key_out;

  TPM_HANDLE_t parent_handle = 0;
  TPM_HANDLE_t sealed_handle = 0;
  TPM_HANDLE_t srk_handle = 0;
  TPMS_AUTH_COMMAND_t authCmd = {0};
  TPM2B_NONCE_t nonceCaller = {0};
  TPMT_SYM_DEF_t symmetric = {0};
  TPM2B_DIGEST_t pcr_digest = {0};
  TPM_RC_t rc;
  TPMI_SH_AUTH_SESSION_t session;
  TPM2B_SENSITIVE_DATA_t data;
  TPM_IESYS_RESOURCE_t rsrc = {0};

  if (ret_decrypted_key == NULL || ret_decrypted_key_size == NULL)
    {
      return GRUB_ERR_BAD_ARGUMENT;
    }

  /* Decode blob: PRIVATE + PUBLIC */
  err = tpm2_luks2_unmarshal_raw(key_data, key_data_size, &sk);
  if (err != GRUB_ERR_NONE)
    {
      return grub_error (GRUB_ERR_BAD_ARGUMENT, "Can't unmarshal blob");
    }

  parent_handle = TPM_RH_OWNER;

  if (srk_data != NULL)
    {
      err = tpm2_luks2_unmarshal_srk(srk_data, srk_data_size, &rsrc);
      if (err != GRUB_ERR_NONE)
        {
          grub_print_error ();
          return grub_error (GRUB_ERR_BAD_ARGUMENT, "Can't load srk from header");
        }
      srk_handle = rsrc.handle;
    }
  else if (TPM_HT_IS_PERSISTENT (parent_handle))
    {
      srk_handle = parent_handle;
    }
  else
    {
      /* Use specified algo */
      if (primary_alg == LUKS2_TOKEN_SYSTEMD_TPM2_ALGO_TYPE_ECC)
        {
          srk_type.noDA = false;
          srk_type.type = TPM_ALG_ECC;
          srk_type.detail.ecc_curve = TPM_ECC_NIST_P256;
        }
      else if (LUKS2_TOKEN_SYSTEMD_TPM2_ALGO_TYPE_RSA)
        {
          srk_type.noDA = false;
          srk_type.type = TPM_ALG_RSA;
          srk_type.detail.rsa_bits = 2048;
        }
      else
        {
          return GRUB_ERR_BAD_ARGUMENT;
        }
    }

  /* Load SRK and sealed and get handles */
  err = tpm2_protector_srk_load(srk_type, &sk, parent_handle, &sealed_handle, &srk_handle);
  if (err != GRUB_ERR_NONE)
    {
      grub_print_error ();
      return grub_error (GRUB_ERR_BAD_ARGUMENT, "Can't load srk");
    }

  /* Start Auth Session */
  nonceCaller.size = TPM_SHA256_DIGEST_SIZE;
  symmetric.algorithm = TPM_ALG_NULL;
  rc = grub_tpm2_startauthsession (TPM_RH_NULL, TPM_RH_NULL, NULL, &nonceCaller, NULL,
				   TPM_SE_POLICY, &symmetric, TPM_ALG_SHA256,
				   &session, NULL, NULL);
  if (rc != TPM_RC_SUCCESS)
    {
      err = grub_error (GRUB_ERR_BAD_DEVICE, "failed to start auth session (TPM2_StartAuthSession: 0x%x)", rc);
      goto exit1;
    }

  /* Create PCR digest from the given setting */
  err = tpm2_luks2_make_pcr_session(session, pcr_mask, pcr_bank, &pcr_digest);
  if(err != GRUB_ERR_NONE)
    goto exit2;

  /* Compare the computed digest with the joined one */
  if (policy_hash_size > 0 && ( policy_hash_size != pcr_digest.size || grub_memcmp(pcr_digest.buffer, policy_hash, policy_hash_size)))
    {
      err = grub_error (GRUB_ERR_BAD_DEVICE, "Current policy digest does not match stored policy digest, cancelling TPM2 authentication attempt.");
      goto exit2;
    }

  /* Unseal Sealed Key */
  authCmd.sessionHandle = session;
  rc = grub_tpm2_unseal (sealed_handle, &authCmd, &data, NULL);
  if (rc != TPM_RC_SUCCESS)
    {
      err = grub_error (GRUB_ERR_BAD_DEVICE, "failed to unseal sealed key (TPM2_Unseal: 0x%x)", rc);
      goto exit2;
    }

  /* Epilogue */
  key_out = grub_malloc (data.size);
  if (key_out == NULL)
    {
      err = grub_error (GRUB_ERR_OUT_OF_MEMORY, N_("no memory left to allocate unlock key buffer"));
      goto exit2;
    }

  grub_memcpy (key_out, data.buffer, data.size);

  *ret_decrypted_key = key_out;
  *ret_decrypted_key_size = data.size;

  err = GRUB_ERR_NONE;

 exit2:
  grub_tpm2_flushcontext (session);
 exit1:
  grub_tpm2_flushcontext (sealed_handle);

  if (!TPM_HT_IS_PERSISTENT (srk_handle))
    grub_tpm2_flushcontext (srk_handle);

  return err;
}