/*
 *  GRUB  --  GRand Unified Bootloader
 *  Copyright (C) 2022 Microsoft Corporation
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

#ifndef GRUB_TPM2_INTERNAL_SRK_HEADER
#define GRUB_TPM2_INTERNAL_SRK_HEADER 1

#include <grub/err.h>
#include "tpm2.h"

grub_err_t
tpm2_protector_srk_check (const TPM_HANDLE_t srk_handle);

grub_err_t
tpm2_protector_srk_get (const grub_srk_type_t srk_type,
			const TPM_HANDLE_t parent,
			TPM_HANDLE_t *srk_handle);

grub_err_t
tpm2_protector_srk_load (const grub_srk_type_t srk_type,
                const tpm2_sealed_key_t *sealed_key,
                const TPM_HANDLE_t parent,
                TPM_HANDLE_t *sealed_handle,
                TPM_HANDLE_t *srk_handle);

const char *
srk_type_to_name (grub_srk_type_t srk_type);

#endif //GRUB_TPM2_INTERNAL_SRK_HEADER
