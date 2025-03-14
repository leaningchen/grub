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

#ifndef GRUB_TPM2_IESYS_HEADER
#define GRUB_TPM2_IESYS_HEADER 1

#include <tss2_buffer.h>
#include <tss2_structs.h>

void
grub_Tss2_iesys_MU_IESYSC_PARAM_ENCRYPT_Unmarshal(grub_tpm2_buffer_t buffer, TPM_IESYSC_PARAM_ENCRYPT_t *p);

void
grub_Tss2_iesys_MU_IESYSC_PARAM_DECRYPT_Unmarshal(grub_tpm2_buffer_t buffer, TPM_IESYSC_PARAM_DECRYPT_t *p);

void
grub_Tss2_iesys_MU_IESYSC_TYPE_POLICY_AUTH_Unmarshal(grub_tpm2_buffer_t buffer, TPM_IESYSC_TYPE_POLICY_AUTH_t *p);

void
grub_Tss2_IESYS_SESSION_Unmarshal(grub_tpm2_buffer_t buffer, TPM_IESYS_SESSION_t *p);

void
grub_Tss2_IESYS_RESOURCE_Unmarshal(grub_tpm2_buffer_t buffer, TPM_IESYS_RESOURCE_t *p);


#endif /* ! GRUB_TPM2_IESYS_HEADER */
