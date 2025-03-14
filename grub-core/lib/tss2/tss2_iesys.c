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

#include <grub/mm.h>
#include <grub/misc.h>

#include <tss2_mu.h>
#include <tss2_iesys.h>

void
grub_Tss2_iesys_MU_IESYSC_PARAM_ENCRYPT_Unmarshal(grub_tpm2_buffer_t buffer, TPM_IESYSC_PARAM_ENCRYPT_t *p)
{
  grub_tpm2_buffer_unpack_u32 (buffer, (grub_uint32_t*)p);
  if (*p != TPM_ENCRYPT && *p != TPM_NO_ENCRYPT)
  {
    buffer->error = 1;
  }
}

void
grub_Tss2_iesys_MU_IESYSC_PARAM_DECRYPT_Unmarshal(grub_tpm2_buffer_t buffer, TPM_IESYSC_PARAM_DECRYPT_t *p)
{
  grub_tpm2_buffer_unpack_u32 (buffer, (grub_uint32_t*)p);
  if (*p != TPM_DECRYPT && *p != TPM_NO_DECRYPT)
  {
    buffer->error = 1;
  }
}

void
grub_Tss2_iesys_MU_IESYSC_TYPE_POLICY_AUTH_Unmarshal(grub_tpm2_buffer_t buffer, TPM_IESYSC_TYPE_POLICY_AUTH_t *p)
{
  grub_tpm2_buffer_unpack_u32 (buffer, (grub_uint32_t*)p);
  if (*p != TPM_POLICY_PASSWORD && *p != TPM_POLICY_AUTH && *p != TPM_NO_POLICY_AUTH)
  {
    buffer->error = 1;
  }
}

static void
grub_Tss2_iesys_MU_BYTE_array_Unmarshal(grub_tpm2_buffer_t buffer,  grub_uint16_t size, char *p, grub_uint16_t bound)
{
   if (size > bound)
   {
    buffer->error = 1;
    return;
   }
   grub_tpm2_buffer_unpack (buffer, &p, size);
}

void
grub_Tss2_IESYS_SESSION_Unmarshal(grub_tpm2_buffer_t buffer, TPM_IESYS_SESSION_t *p)
{
  grub_Tss2_MU_TPM2B_NAME_Unmarshal(buffer, &p->bound_entity);
  grub_Tss2_MU_TPM2B_ENCRYPTED_SECRET_Unmarshal(buffer, &p->encryptedSalt);
  grub_Tss2_MU_TPM2B_DATA_Unmarshal(buffer, &p->salt);
  grub_Tss2_MU_TPMT_SYM_DEF_Unmarshal(buffer, &p->symmetric);
  grub_tpm2_buffer_unpack_u16 (buffer, &p->authHash);
  grub_Tss2_MU_TPM2B_DIGEST_Unmarshal(buffer, &p->sessionKey);
  grub_tpm2_buffer_unpack_u8 (buffer, &p->sessionType);
  grub_tpm2_buffer_unpack_u8 (buffer, ((grub_uint8_t *) &p->sessionAttributes));
  grub_Tss2_MU_TPM2B_NONCE_Unmarshal(buffer, &p->nonceCaller);
  grub_Tss2_MU_TPM2B_NONCE_Unmarshal(buffer, &p->nonceTPM);
  grub_Tss2_iesys_MU_IESYSC_PARAM_ENCRYPT_Unmarshal(buffer, &p->encrypt);
  grub_Tss2_iesys_MU_IESYSC_PARAM_DECRYPT_Unmarshal(buffer, &p->decrypt);
  grub_Tss2_iesys_MU_IESYSC_TYPE_POLICY_AUTH_Unmarshal(buffer, &p->type_policy_session);
  grub_tpm2_buffer_unpack_u16(buffer, &p->sizeSessionValue);
  grub_Tss2_iesys_MU_BYTE_array_Unmarshal(buffer, p->sizeSessionValue, &p->sessionValue[0], sizeof(p->sessionValue));
  grub_tpm2_buffer_unpack_u16(buffer, &p->sizeHmacValue);
}

static void
grub_Tss2_IESYS_RSRC_UNION_Unmarshal(grub_tpm2_buffer_t buffer, grub_uint32_t selector, TPM_IESYS_RSRC_UNION_t *p)
{
  switch (selector) {
    case TPM_IESYSC_KEY_RSRC:
        grub_Tss2_MU_TPM2B_PUBLIC_Unmarshal(buffer, &p->rsrc_key_pub);
        break;
    case TPM_IESYSC_NV_RSRC:
        grub_Tss2_MU_TPM2B_NV_PUBLIC_Unmarshal(buffer, &p->rsrc_nv_pub);
        break;
    case TPM_IESYSC_SESSION_RSRC:
        grub_Tss2_IESYS_SESSION_Unmarshal(buffer, &p->rsrc_session);
        break;
    case TPM_IESYSC_WITHOUT_MISC_RSRC:
        break;
    default:
        buffer->error = 1;
    };
}

void
grub_Tss2_IESYS_RESOURCE_Unmarshal(grub_tpm2_buffer_t buffer, TPM_IESYS_RESOURCE_t *p)
{
  grub_tpm2_buffer_unpack_u32 (buffer, &p->handle);
  grub_Tss2_MU_TPM2B_NAME_Unmarshal (buffer, &p->name);
  grub_tpm2_buffer_unpack_u32 (buffer,  &p->rsrcType);
  grub_Tss2_IESYS_RSRC_UNION_Unmarshal(buffer, p->rsrcType, &p->misc);
}