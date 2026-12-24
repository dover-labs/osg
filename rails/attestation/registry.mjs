// SPDX-License-Identifier: Apache-2.0
const ADAPTERS = Object.freeze([
  { id: 'aws-nitro', schema: 'aws-nitro/1', category: 'attestation', airGapCompatible: true, summary: 'Nitro PCR0-2 enclave attestation profile.' },
  { id: 'jev-asic', schema: 'hardwired-asic/1', category: 'attestation', airGapCompatible: true, summary: 'TypeSafe Jev v1 ASIC chain provenance profile.' },
  { id: 'dcgm-gpu', schema: 'cem-unit/1', category: 'attestation', airGapCompatible: true, summary: 'CEM HardwareAttested GPU-Seconds profile.' },
]);
export const listAttestationAdapters = () => ADAPTERS;
