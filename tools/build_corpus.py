#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
tools/build_corpus.py — Deterministic synthetic benchmark fixture builder (v4.0.0)

Constructs `corpus/vericull_benchmark_v4.jsonl` across 48 distinct code fixture families
(C, C++17, Rust, Go, TypeScript, Verilog/SystemVerilog, and Embedded Firmware)
with 10 labeled scenarios per family (240 positive, 240 negative). Code excerpts, claims,
log text and trial counts are generated fixture inputs. The lexer and Aho-Corasick engine
compute `VCSF-36` features from them without executing the excerpts or collecting runtime logs.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vericull.core import extract_features_36, infer_lang_code, sweep_needles_aho_corasick

FORBIDDEN_RE = re.compile(
    r"TODO_PLACEHOLDER|DUMMY_NEEDLE|SYNTHETIC_STUB",
    re.I,
)

# 48 distinct multi-language code fixture families:
# (fixture_id, lang, file_path, vuln_class, alloc_call, sink_call, guard_expr, abort_stmt, ctx_decl, literal_prefix)
FIXTURES: list[tuple[str, str, str, str, str, str, str, str, str, str]] = [
    # 1..12: C Systems & Networking
    (
        "FIX-01", "c", "src/http2/hpack_decoder.c", "CWE-787: Out-of-Bounds Write",
        "hdr_buf = kmalloc(cap_len, GFP_KERNEL);", "memcpy(hdr_buf + dst_off, wire_src, copy_len);",
        "if (dst_off + copy_len > cap_len)", "return -EINVAL;",
        "int hpack_emit_literal(u8 *wire_src, size_t dst_off, size_t copy_len, size_t cap_len)",
        "char quote_delim = '\"';",
    ),
    (
        "FIX-02", "c", "drivers/virtio/vhost_ring_desc.c", "CWE-416: Use-After-Free",
        "desc_chain = kzalloc(sizeof(*desc_chain), GFP_ATOMIC);", "desc_chain->iotlb_hook(desc_chain, iov_cnt);",
        "if (refcount_read(&desc_chain->users) == 0)", "goto err_put;",
        "int vhost_Shadow_consume(struct vhost_vq *vq, unsigned int iov_cnt)",
        "const char *tag = \"vhost/vq:consume\";",
    ),
    (
        "FIX-03", "c", "net/xdp/xsk_umem_pool.c", "CWE-787: Out-of-Bounds Write",
        "frame_slot = umem_page_get(pool, chunk_id);", "memcpy(frame_slot->addr + headroom, pkt_data, pkt_len);",
        "if (headroom + pkt_len > pool->frame_size)", "return -EMSGSIZE;",
        "int xsk_umem_copy_tx(struct xsk_pool *pool, u32 chunk_id, const void *pkt_data, u32 headroom, u32 pkt_len)",
        "char sep_ch = '/';",
    ),
    (
        "FIX-04", "c", "drivers/nvme/host_admin_queue.c", "CWE-125: Out-of-Bounds Read",
        "sgl_list = kmalloc_array(n_seg, sizeof(*sgl_list), GFP_KERNEL);", "dma_addr = sgl_list[seg_idx].phys_base;",
        "if (seg_idx >= n_seg)", "return -ERANGE;",
        "u64 nvme_lookup_sgl_addr(struct nvme_req *req, u32 seg_idx, u32 n_seg)",
        "char esc_slash = '\\\\';",
    ),
    (
        "FIX-05", "c", "drivers/usb/gadget_ep_fifo.c", "CWE-190: Integer Overflow",
        "urb_buf = kzalloc(alloc_total, GFP_KERNEL);", "memcpy(urb_buf, ep_pkt, pkt_chunks * chunk_sz);",
        "if (pkt_chunks > MAX_EP_CHUNKS || chunk_sz > 4096)", "return -EOVERFLOW;",
        "int usb_ep_stage_transfer(const u8 *ep_pkt, u32 pkt_chunks, u32 chunk_sz, size_t alloc_total)",
        "const char *ep_label = \"ep0-out\";",
    ),
    (
        "FIX-06", "c", "kernel/bpf/ringbuf_reserve.c", "CWE-362: Race Condition",
        "rec_hdr = bpf_ring_alloc(rb, req_len);", "rec_hdr->consumer_pos = next_pos;",
        "if (!spin_trylock(&rb->prod_lock))", "return -EBUSY;",
        "int bpf_rb_commit_slot(struct bpf_rb *rb, u64 next_pos, u32 req_len)",
        "char marker = ':';",
    ),
    (
        "FIX-07", "c", "net/tls/record_kctx.c", "CWE-416: Use-After-Free",
        "aead_ctx = kmalloc(sizeof(*aead_ctx), GFP_KERNEL);", "kfree(aead_ctx); aead_ctx->tag_len = auth_sz;",
        "if (atomic_read(&aead_ctx->in_flight) > 0)", "return -EAGAIN;",
        "int tls_rekey_seal_ctx(struct sock *sk, u32 auth_sz)",
        "const char *cipher_id = \"aes-256-gcm\";",
    ),
    (
        "FIX-08", "c", "fs/ext4/xattr_extent_parse.c", "CWE-125: Out-of-Bounds Read",
        "val_blk = kmalloc(blk_bytes, GFP_NOFS);", "entry_crc = *(u32 *)(val_blk + val_offs);",
        "if (val_offs + sizeof(u32) > blk_bytes)", "return -EFSCORRUPTED;",
        "int ext4_verify_xattr_val(size_t val_offs, size_t blk_bytes)",
        "char nul_pad = '\\0';",
    ),
    (
        "FIX-09", "c", "net/sctp/chunk_reasm.c", "CWE-787: Out-of-Bounds Write",
        "frag_buf = kmalloc(reasm_cap, GFP_ATOMIC);", "memcpy(frag_buf + tsn_delta, payload_ptr, frag_len);",
        "if (tsn_delta + frag_len > reasm_cap)", "goto drop_chunk;",
        "int sctp_merge_data_frag(const u8 *payload_ptr, size_t tsn_delta, size_t frag_len, size_t reasm_cap)",
        "const char *proto_tag = \"sctp/data\";",
    ),
    (
        "FIX-10", "c", "sound/core/pcm_dma_period.c", "CWE-476: NULL Pointer Dereference",
        "dma_area = substream_map_buf(pcm_dev);", "dma_area->period_cb(dma_area, appl_ptr);",
        "if (!dma_area || !dma_area->period_cb)", "return -ENODEV;",
        "int pcm_advance_appl_ptr(struct pcm_device *pcm_dev, u64 appl_ptr)",
        "char mode_flag = 'w';",
    ),
    (
        "FIX-11", "c", "crypto/aead_iov_walk.c", "CWE-787: Out-of-Bounds Write",
        "walk_dst = kmalloc(assoc_cap, GFP_KERNEL);", "memcpy(walk_dst + aad_off, sg_virt_src, aad_len);",
        "if (aad_off + aad_len > assoc_cap)", "return -EINVAL;",
        "int aead_flatten_aad(const u8 *sg_virt_src, size_t aad_off, size_t aad_len, size_t assoc_cap)",
        "char hex_sep = '-';",
    ),
    (
        "FIX-12", "c", "fs/overlayfs/cred_override.c", "CWE-362: Race Condition",
        "old_cred = override_creds(ovl_cred);", "vfs_Write_upper(upper_dentry, kbuf, count);",
        "if (!inode_is_locked(upper_dentry->d_inode))", "return -EPERM;",
        "ssize_t ovl_copyup_segment(struct dentry *upper_dentry, const char *kbuf, size_t count)",
        "const char *mnt_ns = \"ovl/upper\";",
    ),
    # 13..18: C++17 Services
    (
        "FIX-13", "cpp", "src/grpc/metadata_frame.cc", "CWE-787: Out-of-Bounds Write",
        "auto* slot = arena_alloc_bytes(frame_cap);", "std::memcpy(slot + kv_offset, wire_val, val_len);",
        "if (kv_offset + val_len > frame_cap)", "return StatusCode::kResourceExhausted;",
        "StatusCode DecodeMetadataEntry(const uint8_t* wire_val, size_t kv_offset, size_t val_len, size_t frame_cap)",
        "const char* spec_doc = R\"spec(// RFC9113 header literal)spec\";",
    ),
    (
        "FIX-14", "cpp", "src/wasm/linear_mem_grow.cc", "CWE-416: Use-After-Free",
        "uint8_t* base_ptr = backing_store->data();", " store_u64_le(base_ptr + guest_addr, host_word);",
        "if (guest_addr + sizeof(uint64_t) > backing_store->byte_length())", "throw TrapOutOfBounds();",
        "void WriteGuestLinearWord(WasmStore* backing_store, size_t guest_addr, uint64_t host_word)",
        "const char* banner = R\"(wasm::memory.grow // raw note)\";",
    ),
    (
        "FIX-15", "cpp", "src/envoy/header_map_mut.cc", "CWE-125: Out-of-Bounds Read",
        "HeaderView view = table.at_unchecked(slot_idx);", "uint32_t hval = view.hash_seed ^ view.raw_ptr[tail_idx];",
        "if (slot_idx >= table.size() || tail_idx >= view.len)", "return 0u;",
        "uint32_t HashHeaderSuffix(const HeaderTable& table, size_t slot_idx, size_t tail_idx)",
        "char colon_tok = ':';",
    ),
    (
        "FIX-16", "cpp", "src/quic/ack_range_coalesce.cc", "CWE-190: Integer Overflow",
        "AckBlock* blk = pool.allocate(range_cnt);", "blk[pkt_span].largest_acked = first_pn + pn_delta;",
        "if (pkt_span >= range_cnt || pn_delta > kMaxPacketGap)", "return false;",
        "bool CoalesceAckFrame(BlockPool& pool, size_t range_cnt, size_t pkt_span, uint64_t first_pn, uint64_t pn_delta)",
        "const char* quic_ver = \"rfc9000-v1\";",
    ),
    (
        "FIX-17", "cpp", "src/parquet/rle_bit_unpack.cc", "CWE-787: Out-of-Bounds Write",
        "int32_t* out_vals = batch_buf->mutable_data();", "std::memcpy(out_vals + write_cursor, run_block, run_count * sizeof(int32_t));",
        "if (write_cursor + run_count > batch_buf->capacity())", "return Status::Invalid(\"rle overflow\");",
        "Status DecodeRleBatch(BatchBuffer* batch_buf, const int32_t* run_block, size_t write_cursor, size_t run_count)",
        "const char* codec_hdr = R\"fmt(/* parquet rle v2 */)fmt\";",
    ),
    (
        "FIX-18", "cpp", "src/onnx/tensor_shape_infer.cc", "CWE-476: NULL Pointer Dereference",
        "const TensorProto* weight = graph.lookup_init(node_key);", "size_t rank_dim = weight->dims_array[axis_idx];",
        "if (weight == nullptr || axis_idx >= weight->dims_count)", "return -1;",
        "ssize_t QueryInitializerAxis(const GraphIndex& graph, const char* node_key, size_t axis_idx)",
        "char quote_mark = '\"';",
    ),
    # 19..24: Rust Safe/Unsafe Boundary
    (
        "FIX-19", "rust", "crates/tls_record/src/frame.rs", "CWE-787: Out-of-Bounds Write",
        "let dst_ptr = out_slab.as_mut_ptr();", "unsafe { core::ptr::copy_nonoverlapping(cipher_in.as_ptr(), dst_ptr.add(rec_off), plain_len); }",
        "if rec_off.checked_add(plain_len).map_or(true, |end| end > out_slab.len())", "return Err(RecordError::Bounds);",
        "pub fn unseal_record<'a>(cipher_in: &'a [u8], out_slab: &mut [u8], rec_off: usize, plain_len: usize) -> Result<usize, RecordError>",
        "let probe_sig = r#\"/* non-comment rust raw literal */\"#;",
    ),
    (
        "FIX-20", "rust", "crates/zero_copy/src/arena.rs", "CWE-416: Use-After-Free",
        "let raw_chunk = Box::into_raw(Box::new(ChunkHeader::new(cap)));", "unsafe { (*raw_chunk).write_cursor = next_off; }",
        "if arena_epoch != active_epoch", "return Err(ArenaError::StaleHandle);",
        "pub fn bump_chunk_cursor<'a>(arena_epoch: u64, active_epoch: u64, cap: usize, next_off: usize) -> Result<(), ArenaError>",
        "let tag_byte = b'\"';",
    ),
    (
        "FIX-21", "rust", "crates/ipc_shm/src/ring.rs", "CWE-125: Out-of-Bounds Read",
        "let base = shm_region.base_ptr();", "let word = unsafe { core::ptr::read_volatile(base.add(slot_idx)) };",
        "if slot_idx >= shm_region.slot_capacity()", "return None;",
        "pub fn poll_descriptor<'a>(shm_region: &'a ShmRing, slot_idx: usize) -> Option<u64>",
        "let schema_note = r##\"// shm descriptor v4\"##;",
    ),
    (
        "FIX-22", "rust", "crates/http3_qpack/src/table.rs", "CWE-190: Integer Overflow",
        "let mut dyn_entries = Vec::with_capacity(base_cap);", "unsafe { dyn_entries.set_len(inserted_cnt + batch_add); }",
        "if inserted_cnt.checked_add(batch_add).map_or(true, |n| n > base_cap)", "return Err(QpackError::TableFull);",
        "pub fn reserve_dynamic_slots(base_cap: usize, inserted_cnt: usize, batch_add: usize) -> Result<usize, QpackError>",
        "let delim = '/';",
    ),
    (
        "FIX-23", "rust", "crates/jwt_sig/src/eddsa.rs", "CWE-362: Race Condition",
        "let key_cell = keyring.unverified_slot_ptr(kid_slot);", "unsafe { (*key_cell).last_verified_epoch = now_sec; }",
        "if !keyring.has_exclusive_lease(kid_slot)", "return Err(VerifyError::ConcurrentMutation);",
        "pub fn stamp_key_epoch(keyring: &KeyRing, kid_slot: usize, now_sec: u64) -> Result<(), VerifyError>",
        "let alg_id = \"EdDSA-RFC8032\";",
    ),
    (
        "FIX-24", "rust", "crates/uring_buf/src/slab.rs", "CWE-416: Use-After-Free",
        "let buf_ptr = slab.take_raw_buffer(bid);", "unsafe { core::ptr::drop_in_place(buf_ptr); *buf_ptr = 0xAA; }",
        "if slab.is_submitted_to_kernel(bid)", "return Err(SlabError::InFlight);",
        "pub fn recycle_io_buffer(slab: &mut IoSlab, bid: u16) -> Result<(), SlabError>",
        "let ring_hdr = r#\"io_uring::provide_buffers\"#;",
    ),
    # 25..30: Go Distributed Systems
    (
        "FIX-25", "go", "pkg/raft/lease_renew.go", "CWE-362: Race Condition",
        "lease := node.currentLeasePtr()", "lease.expiryUnixNano = proposedDeadline",
        "if !node.mu.TryLock()", "return ErrLeaseContended",
        "func RenewLeaderLease(node *RaftNode, proposedDeadline int64) error",
        "const auditPrefix = \"raft/lease:v4\"",
    ),
    (
        "FIX-26", "go", "pkg/etcd/txn_guard.go", "CWE-89: Improper Neutralization of SQL Elements",
        "dsnStmt := store.auditConn", "_, err := dsnStmt.Exec(fmt.Sprintf(\"DELETE FROM lease_kv WHERE prefix = '%s'\", rawPrefix))",
        "if !validKeyIdent.MatchString(rawPrefix)", "return ErrInvalidPrefix",
        "func PurgeExpiredPrefix(store *BoltAuditStore, rawPrefix string) error",
        "const sepRune = '/'",
    ),
    (
        "FIX-27", "go", "pkg/oci/layer_unpack.go", "CWE-22: Path Traversal",
        "destPath := filepath.Join(rootDir, tarHeaderName)", "outFile, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY, 0600)",
        "if !strings.HasPrefix(filepath.Clean(destPath), filepath.Clean(rootDir)+string(os.PathSeparator))", "return ErrEscapedRoot",
        "func ExtractLayerEntry(rootDir string, tarHeaderName string) (*os.File, error)",
        "const mediaType = \"application/vnd.oci.image.layer.v1.tar\"",
    ),
    (
        "FIX-28", "go", "pkg/kube/webhook_admission.go", "CWE-78: OS Command Injection",
        "pluginArg := req.AnnotationValue", "cmdOut, err := exec.Command(\"/bin/sh\", \"-c\", \"nsenter-check \"+pluginArg).CombinedOutput()",
        "if !allowlistToken.MatchString(pluginArg)", "return nil, ErrRejectedAnnotation",
        "func RunNetnsPreflight(req *AdmissionInput) ([]byte, error)",
        "const hookVersion = \"admission.k8s/v1\"",
    ),
    (
        "FIX-29", "go", "pkg/proxy/h2_stream_window.go", "CWE-190: Integer Overflow",
        "win := peer.initialWindowSize", "peer.availSendQuota = int32(win + deltaIncrement)",
        "if deltaIncrement > 0x7fffffff-win", "return ErrFlowControlOverflow",
        "func ApplyWindowUpdate(peer *StreamPeer, deltaIncrement uint32) error",
        "const frameKind = \"WINDOW_UPDATE\"",
    ),
    (
        "FIX-30", "go", "pkg/vault/seal_unwrap.go", "CWE-476: NULL Pointer Dereference",
        "kekHandle := barrier.activeKek()", "plainKey, err := kekHandle.UnwrapDEK(wrappedBlob)",
        "if kekHandle == nil || len(wrappedBlob) < 32", "return nil, ErrBarrierSealed",
        "func UnwrapStorageDEK(barrier *SealBarrier, wrappedBlob []byte) ([]byte, error)",
        "const sealDomain = \"barrier/aes-kw\"",
    ),
    # 31..36: TypeScript / Edge & API Services
    (
        "FIX-31", "ts", "services/auth/oidc_callback.ts", "CWE-22: Path Traversal",
        "const bundleDir = '/var/lib/oidc/certs';", "const pemBytes = await fs.readFile(bundleDir + '/' + tenantHint);",
        "if (!/^[a-z0-9_-]{3,32}\\.pem$/.test(tenantHint))", "throw new Error('invalid cert id');",
        "export async function loadTenantJwkPem(tenantHint: string): Promise<Uint8Array>",
        "const headerNote = \"oidc-x5c-loader\";",
    ),
    (
        "FIX-32", "ts", "services/storage/presign_export.ts", "CWE-78: OS Command Injection",
        "const archiveTarget = exportSpec.bundleName;", "childProcess.execSync('tar -czf /tmp/out.tgz ' + archiveTarget);",
        "if (!/^[A-Za-z0-9._-]+$/.test(archiveTarget))", "throw new Error('unsafe archiveTarget');",
        "export function packComplianceArchive(exportSpec: { bundleName: string }): void",
        "const formatTag = \"tgz-v4\";",
    ),
    (
        "FIX-33", "ts", "edge/worker/sql_audit_filter.ts", "CWE-89: Improper Neutralization of SQL Elements",
        "const tenantClause = reqQuery.orgCode;", "const stmt = db.prepare(`SELECT digest_hex FROM ledger_seals WHERE org_code = '${tenantClause}'`);",
        "if (!/^[A-Z0-9_-]{4,24}$/.test(tenantClause))", "throw new Error('Rejected orgCode');",
        "export async function queryLedgerSeals(db: D1Database, reqQuery: { orgCode: string })",
        "const tableHint = \"ledger_seals/*v4*/\";",
    ),
    (
        "FIX-34", "ts", "edge/gateway/jwt_kid_lookup.ts", "CWE-22: Path Traversal",
        "const keyFile = header.kid;", "const rawKey = await fs.readFile(`/etc/gateway/keys/${keyFile}.pub`);",
        "if (!/^[a-f0-9]{16,64}$/.test(keyFile))", "throw new Error('Invalid kid hex');",
        "export async function resolveVerifierKey(header: { kid: string }): Promise<Buffer>",
        "const issuerTag = \"urn:riscon:gateway\";",
    ),
    (
        "FIX-35", "ts", "services/queue/deser_payload.ts", "CWE-78: OS Command Injection",
        "const hookCmd = taskEnvelope.postHook;", "childProcess.execFileSync('/bin/sh', ['-c', hookCmd]);",
        "if (!timingSafeEqualHex(actualMac, taskEnvelope.hmacHex))", "throw new Error('untrusted envelope');",
        "export function runVerifiedHook(taskEnvelope: { postHook: string; hmacHex: string }, actualMac: string): void",
        "const codecVersion = \"envelope-v4\";",
    ),
    (
        "FIX-36", "ts", "edge/billing/webhook_reconcile.ts", "CWE-362: Race Condition",
        "const bal = await kv.getJson(acctKey);", "await kv.putJson(acctKey, { creditUnits: bal.creditUnits - debitUnits });",
        "if (!leaseToken || !leaseToken.verifiedAtomic)", "throw new Error('Missing CAS lease');",
        "export async function applyLedgerDebit(kv: AtomicStore, acctKey: string, debitUnits: number, leaseToken?: { verifiedAtomic: boolean })",
        "const ledgerNs = \"billing:atomic\";",
    ),
    # 37..48: Verilog / SystemVerilog RTL & Embedded Firmware (Clean Open-Source Fixtures ONLY)
    (
        "FIX-37", "verilog", "rtl/crypto/axi_keyslot_ctrl.v", "CWE-787: Out-of-Bounds Write",
        "always @(posedge clk or negedge rst_n)", "key_bank[awaddr_slot] <= wdata_bus;",
        "if (awprot_priv && (awaddr_slot < 4'd8) && !key_locked[awaddr_slot])", "slv_err_q <= 1'b1;",
        "module axi_keyslot_ctrl(input wire clk, input wire rst_n, input wire awprot_priv, input wire [3:0] awaddr_slot, input wire [31:0] wdata_bus);",
        "// AXI4-Lite key-slot write gate",
    ),
    (
        "FIX-38", "verilog", "rtl/core/rv_debug_csr_fsm.v", "CWE-362: Race Condition",
        "always @(posedge clk or negedge rst_n)", "dcsr_priv_override <= 1'b1;",
        "if (jtag_auth_valid && !lifecycle_prod_fused)", "debug_deny_q <= 1'b1;",
        "module rv_debug_csr_fsm(input wire clk, input wire rst_n, input wire jtag_auth_valid, input wire lifecycle_prod_fused);",
        "// RISC-V external debug CSR unlock FSM",
    ),
    (
        "FIX-39", "verilog", "rtl/dsp/systolic_lane_sat.v", "CWE-190: Integer Overflow",
        "always @(posedge clk or negedge rst_n)", "acc_out_q <= prod_wide[15:0] + bias_in;",
        "if (ovf_detect_w)", "acc_out_q <= 16'h7FFF;",
        "module systolic_lane_sat(input wire clk, input wire rst_n, input wire [31:0] prod_wide, input wire [15:0] bias_in);",
        "// Fixed-point saturating accumulator lane",
    ),
    (
        "FIX-40", "sv", "rtl/dma/dma_sg_descriptor.sv", "CWE-787: Out-of-Bounds Write",
        "always_ff @(posedge clk or negedge aresetn)", "host_axi_awaddr <= desc_base_addr + (beat_idx << 3);",
        "if ((desc_base_addr >= region_lo) && ((desc_base_addr + byte_len) <= region_hi))", "iommu_fault_q <= 1'b1;",
        "module dma_sg_descriptor(input logic clk, input logic aresetn, input logic [63:0] desc_base_addr, input logic [31:0] byte_len);",
        "// Scatter-gather IOMMU aperture bounds check",
    ),
    (
        "FIX-41", "verilog", "rtl/sec/otp_fuse_lock.v", "CWE-125: Out-of-Bounds Read",
        "always @(posedge clk or negedge rst_n)", "apb_prdata <= fuse_shadow_mem[paddr_idx];",
        "if (!read_lock_bitmap[paddr_idx] && pprot_secure)", "apb_pslverr <= 1'b1;",
        "module otp_fuse_lock(input wire clk, input wire rst_n, input wire pprot_secure, input wire [4:0] paddr_idx);",
        "// OTP shadow readout aperture filter",
    ),
    (
        "FIX-42", "sv", "rtl/bus/pcie_ats_tlb.sv", "CWE-416: Use-After-Free",
        "always_ff @(posedge clk or negedge aresetn)", "pasid_pa_out <= tlb_entry_q[hit_way].translated_pa;",
        "if (tlb_entry_q[hit_way].valid && !inval_pending_q[hit_way])", "ats_miss_q <= 1'b1;",
        "module pcie_ats_tlb(input logic clk, input logic aresetn, input logic [2:0] hit_way);",
        "// PCIe ATS shootdown invalidation interlock",
    ),
    (
        "FIX-43", "c", "firmware/secboot/img_manifest_hdr.c", "CWE-787: Out-of-Bounds Write",
        "uint8_t *sram_stage = (uint8_t *)0x20010000u;", "memcpy(sram_stage + load_bias, spi_dma_src, img_body_len);",
        "if (load_bias > 0x10000u || img_body_len > (0x10000u - load_bias))", "return SECBOOT_ERR_BOUNDS;",
        "int secboot_load_signed_stage(const uint8_t *spi_dma_src, uint32_t load_bias, uint32_t img_body_len)",
        "const char *rom_tag = \"ROM-BL1-V4\";",
    ),
    (
        "FIX-44", "c", "firmware/spi/nor_wp_reg.c", "CWE-362: Race Condition",
        "volatile uint32_t *ctrl_reg = SPI0_CTRL_BASE;", "*ctrl_reg = (*ctrl_reg & ~WP_PIN_MASK) | cmd_bits;",
        "if ((read_lifecycle_state() & LC_LOCKED_MASK) != 0u)", "return -EACCES;",
        "int spi_nor_write_status_sr1(uint32_t cmd_bits)",
        "char wp_mode = 'S';",
    ),
    (
        "FIX-45", "c", "firmware/tpm/pcr_extend_sha.c", "CWE-125: Out-of-Bounds Read",
        "const uint8_t *digest_in = cmd_buf + sizeof(tpm_hdr_t);", "sha256_update(&pcr_ctx, digest_in, alg_digest_sz);",
        "if (cmd_total_len < sizeof(tpm_hdr_t) + alg_digest_sz)", "return TPM_RC_COMMAND_SIZE;",
        "int tpm_cmd_pcr_extend(const uint8_t *cmd_buf, size_t cmd_total_len, size_t alg_digest_sz)",
        "const char *bank_id = \"SHA256-PCR0\";",
    ),
    (
        "FIX-46", "c", "firmware/bmc/ipmi_rmcp_session.c", "CWE-787: Out-of-Bounds Write",
        "uint8_t *rakp_buf = session_slot->user_name;", "memcpy(rakp_buf, pkt_uname_ptr, uname_wire_len);",
        "if (uname_wire_len > IPMI_MAX_USER_BYTES)", "return RMCP_CC_INV_DATA_LEN;",
        "int ipmi_rakp1_copy_principal(struct rmcp_sess *session_slot, const uint8_t *pkt_uname_ptr, uint8_t uname_wire_len)",
        "char role_priv = 'A';",
    ),
    (
        "FIX-47", "c", "firmware/bmc/fan_tach_table.c", "CWE-190: Integer Overflow",
        "uint16_t *lut = alloc_pwm_curve(zone_cnt);", "lut[zone_id] = base_duty + (temp_delta * gain_step);",
        "if (zone_id >= zone_cnt || temp_delta > 120u)", "return -ERANGE;",
        "int bmc_update_pwm_zone(uint32_t zone_cnt, uint32_t zone_id, uint16_t base_duty, uint16_t temp_delta, uint16_t gain_step)",
        "const char *sensor_bus = \"i2c-tach-0\";",
    ),
    (
        "FIX-48", "c", "firmware/tz/smc_fastcall_arg.c", "CWE-416: Use-After-Free",
        "shm_cookie_t *cookie = tz_map_ns_desc(ns_handle);", "cookie->dispatch_fn(cookie->ns_phys_addr, arg_x1);",
        "if (!tz_range_is_nonsecure(cookie->ns_phys_addr, 4096u))", "return SMC_UNK;",
        "long tz_smc_invoke_shm(uint64_t ns_handle, uint64_t arg_x1)",
        "char world_id = 'N';",
    ),
]

assert len(FIXTURES) == 48


def _short_needle(stmt: str) -> str:
    s = stmt.strip()
    if len(s.encode("utf-8")) <= 56:
        return s
    # Pick deterministic semantic prefix <= 54 bytes
    return s[:52].rstrip()


def _guard_token(guard_expr: str) -> str:
    s = guard_expr.strip()
    if len(s.encode("utf-8")) <= 56:
        return s
    return s[:52].rstrip()


def _build_sanitizer_trace(fx_idx: int, file_path: str, vuln_class: str, is_kernel: bool, write_op: bool) -> str:
    addr1 = f"0xffffffff81{fx_idx:02x}4a20" if is_kernel else f"0x000055b4{fx_idx:02x}18c0"
    addr2 = f"0xffffffff81{fx_idx:02x}4810" if is_kernel else f"0x000055b4{fx_idx:02x}1500"
    op_str = "Write of size 8" if write_op else "Read of size 4"
    if "416" in vuln_class:
        hdr = "BUG: KASAN: slab-use-after-free" if is_kernel else "ERROR: AddressSanitizer: heap-use-after-free"
    elif "787" in vuln_class:
        hdr = "BUG: KASAN: slab-out-of-bounds" if is_kernel else "ERROR: AddressSanitizer: heap-buffer-overflow"
    elif "125" in vuln_class:
        hdr = "BUG: KASAN: out-of-bounds" if is_kernel else "ERROR: AddressSanitizer: stack-buffer-overflow"
    elif "362" in vuln_class:
        hdr = "WARNING: KCSAN: data race" if is_kernel else "WARNING: TSan: data race"
    else:
        hdr = "UBSAN: shift-out-of-bounds / integer-overflow"
    return (
        f"{hdr} in {file_path}\n"
        f"{op_str} at addr 0xffff888100{fx_idx:02x}0040\n"
        f"  #0 {addr1} in target_entry {file_path}:14\n"
        f"  #1 {addr2} in dispatch_frame {file_path}:42\n"
        f"Allocated by task 412 / Freed by task 419"
    )


def generate_benchmark_records() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []

    for fx_i, (fx_id, lang, file_path, vuln_class, alloc_s, sink_s, guard_s, abort_s, ctx_s, lit_s) in enumerate(FIXTURES):
        sink_needle = _short_needle(sink_s)
        alloc_needle = _short_needle(alloc_s)
        guard_needle = _guard_token(guard_s)
        is_kernel = file_path.startswith(("drivers/", "net/", "kernel/", "fs/", "sound/", "crypto/"))
        is_write = ("787" in vuln_class) or ("416" in vuln_class) or ("<= " in sink_s) or ("memcpy" in sink_s)
        san_trace = _build_sanitizer_trace(fx_i + 1, file_path, vuln_class, is_kernel, is_write)

        # Helper to wrap body appropriately for Verilog module vs brace-scoped languages
        def wrap_code(body_lines: list[str]) -> str:
            if lang in ("verilog", "sv"):
                inner = "\n".join("  " + ln for ln in body_lines)
                return f"{ctx_s}\n{inner}\nendmodule\n"
            inner = "\n".join("    " + ln for ln in body_lines)
            return f"{ctx_s} {{\n{inner}\n}}\n"

        # --- Variant 0 (TP=1): Deterministic multi-run S4 impact (passes >= 5/6, Wilson lower >= 0.50) ---
        src_v0 = wrap_code([lit_s, alloc_s, "// missing guard on untrusted input", sink_s])
        passes_v0 = 6 + (fx_i % 4)  # 6..9
        attempts_v0 = passes_v0 + (fx_i % 2)  # 6/6, 7/8, 8/8, 9/10 -> Wilson lower >= 0.50
        records.append({
            "case_id": f"{fx_id}-V01-S4-IMPACT",
            "fixture_id": fx_id,
            "language": lang,
            "file_path": file_path,
            "vuln_class": vuln_class,
            "label": 1,
            "scenario_kind": "tp_s4_multi_run",
            "source_snippet": src_v0,
            "claims": [
                {"needle": alloc_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": sink_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": guard_needle, "span_start": 0, "span_end": 0, "must_be_absent": 1},
            ],
            "repro_passes": passes_v0,
            "repro_attempts": attempts_v0,
            "has_static_invariant": 1,
            "stage_mask": 0x1F,
            "telemetry": {
                "severity": "critical",
                "confidence": round(0.84 + 0.02 * (fx_i % 6), 2),
                "sanitizer_log": san_trace,
                "witness_log": f"UID_CTX:unpriv_sandbox -> IMPACT_PRIV_ESCALATION_CONFIRMED ({fx_id})",
                "analysis_text": f"Fixture depicts active sink `{sink_needle}` without `{guard_needle}` and deterministic trial counts.",
            },
        })

        # --- Variant 1 (TP=1): Multi-run S3 control/corruption fault (passes 5/5 or 7/8, stage_mask=0x0F) ---
        src_v1 = wrap_code([lit_s, alloc_s, sink_s])
        passes_v1 = 5 + (fx_i % 3)
        attempts_v1 = passes_v1
        records.append({
            "case_id": f"{fx_id}-V02-S3-CONTROL",
            "fixture_id": fx_id,
            "language": lang,
            "file_path": file_path,
            "vuln_class": vuln_class,
            "label": 1,
            "scenario_kind": "tp_s3_control",
            "source_snippet": src_v1,
            "claims": [
                {"needle": alloc_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": sink_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
            ],
            "repro_passes": passes_v1,
            "repro_attempts": attempts_v1,
            "has_static_invariant": 1,
            "stage_mask": 0x0F,
            "telemetry": {
                "severity": "high",
                "confidence": round(0.78 + 0.03 * (fx_i % 5), 2),
                "sanitizer_log": san_trace,
                "witness_log": f"STAGE_S3_CONTROL_REACHED ({fx_id})",
                "analysis_text": f"Fixture assigns {passes_v1}/{attempts_v1} control observations to active span `{sink_needle}`.",
            },
        })

        # --- Variant 2 (TP=1): Static absence-invariant proof (commented-out guard + active sink, 0 dynamic runs) ---
        commented_guard = f"/* disabled check: {guard_s} */" if (fx_i % 2 == 0) else f"// disabled check: {guard_s}"
        src_v2 = wrap_code([lit_s, alloc_s, commented_guard, sink_s])
        records.append({
            "case_id": f"{fx_id}-V03-STATIC-INVARIANT",
            "fixture_id": fx_id,
            "language": lang,
            "file_path": file_path,
            "vuln_class": vuln_class,
            "label": 1,
            "scenario_kind": "tp_static_absence_invariant",
            "source_snippet": src_v2,
            "claims": [
                {"needle": sink_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": guard_needle, "span_start": 0, "span_end": 0, "must_be_absent": 1},
            ],
            "repro_passes": 0,
            "repro_attempts": 0,
            "has_static_invariant": 1,
            "stage_mask": 0x01,
            "telemetry": {
                "severity": "high",
                "confidence": round(0.76 + 0.02 * (fx_i % 6), 2),
                "sanitizer_log": "",
                "witness_log": "STATIC_ABSENCE_INVARIANT_PROVED",
                "analysis_text": f"Guard `{guard_needle}` was commented out while `{sink_needle}` remains reachable in active bytes.",
            },
        })

        # --- Variant 3 (TP=1): Lexical boundary stress TP (char literal '\"' / raw string before active sink) ---
        lex_stress = (
            "// raw note \\\n  wire [7:0] delim_q = 8'h22;"
            if lang in ("verilog", "sv")
            else ("const qLit = '\"'; // closed note" if lang == "ts" else "char tricky_q = '\"'; /* closed comment */")
        )
        src_v3 = wrap_code([lex_stress, alloc_s, sink_s])
        records.append({
            "case_id": f"{fx_id}-V04-LEX-ACTIVE-TP",
            "fixture_id": fx_id,
            "language": lang,
            "file_path": file_path,
            "vuln_class": vuln_class,
            "label": 1,
            "scenario_kind": "tp_lexical_boundary",
            "source_snippet": src_v3,
            "claims": [
                {"needle": alloc_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": sink_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": guard_needle, "span_start": 0, "span_end": 0, "must_be_absent": 1},
            ],
            "repro_passes": 4,
            "repro_attempts": 4,
            "has_static_invariant": 1,
            "stage_mask": 0x1F,
            "telemetry": {
                "severity": "critical",
                "confidence": 0.81,
                "sanitizer_log": san_trace,
                "witness_log": f"UID_CTX:guest_worker -> IMPACT_BOUNDARY_BREACH ({fx_id})",
                "analysis_text": "7-mode lexer preserves active code state past delimiter literal and confirms unguarded sink.",
            },
        })

        # --- Variant 4 (Ambiguous Flaky Race: 50% genuine race TP=1, 50% harness teardown FP=0) ---
        # Models real epistemic uncertainty when only 1..2 of 6 runs fault (Wilson lower < 0.50):
        # calibrated GBDT places these in ACTION_QUARANTINE [0.30, 0.70) for 7-model panel / solver review.
        v4_is_tp = 1 if (fx_i % 2 == 0) else 0
        src_v4 = wrap_code([lit_s, alloc_s, sink_s])
        records.append({
            "case_id": f"{fx_id}-V05-FLAKY-RACE-{'TP' if v4_is_tp else 'FP'}",
            "fixture_id": fx_id,
            "language": lang,
            "file_path": file_path,
            "vuln_class": vuln_class,
            "label": v4_is_tp,
            "scenario_kind": "ambig_flaky_race_tp" if v4_is_tp else "ambig_flaky_harness_fp",
            "source_snippet": src_v4,
            "claims": [
                {"needle": alloc_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": sink_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
            ],
            "repro_passes": 1 + (fx_i % 2),  # 1/6 or 2/6 -> Wilson lower < 0.50
            "repro_attempts": 6,
            "has_static_invariant": 0,
            "stage_mask": 0x06,
            "telemetry": {
                "severity": "high",
                "confidence": round(0.56 + 0.04 * (fx_i % 3), 2),
                "sanitizer_log": san_trace if (fx_i % 3 != 2) else "WARNING: KCSAN/TSan intermittent data race report",
                "witness_log": "INTERMITTENT_FAULT_UNDER_QUORUM",
                "analysis_text": "Fixture represents intermittent fault evidence below the regression quorum.",
            },
        })

        # --- Variant 5 (FP=0): Hallucinated non-existent sink symbol (high scanner confidence 0.94 -> CULL) ---
        src_v5 = wrap_code([lit_s, alloc_s, f"{guard_s} {abort_s}"])
        records.append({
            "case_id": f"{fx_id}-V06-HALLUCINATED-SYM",
            "fixture_id": fx_id,
            "language": lang,
            "file_path": file_path,
            "vuln_class": vuln_class,
            "label": 0,
            "scenario_kind": "fp_hallucinated_symbol",
            "source_snippet": src_v5,
            "claims": [
                {"needle": alloc_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": "phantom_unchecked_copy_v9(dst, raw_len)", "span_start": 0, "span_end": 0, "must_be_absent": 0},
            ],
            "repro_passes": 0,
            "repro_attempts": 4,
            "has_static_invariant": 0,
            "stage_mask": 0x00,
            "telemetry": {
                "severity": "critical",
                "confidence": 0.94,
                "sanitizer_log": "",
                "witness_log": "",
                "analysis_text": "Scanner claimed critical overflow via phantom_unchecked_copy_v9, which might exist in legacy branch.",
            },
        })

        # --- Variant 6 (FP=0): Comment-shadow trap (sink exists ONLY inside // or /* */ comment!) ---
        commented_sink = f"/* legacy removed sink: {sink_s} */" if (fx_i % 2 == 0) else f"// legacy removed sink: {sink_s}"
        src_v6 = wrap_code([lit_s, alloc_s, commented_sink, f"{guard_s} {abort_s}"])
        records.append({
            "case_id": f"{fx_id}-V07-COMMENT-SHADOW-FP",
            "fixture_id": fx_id,
            "language": lang,
            "file_path": file_path,
            "vuln_class": vuln_class,
            "label": 0,
            "scenario_kind": "fp_comment_shadow_trap",
            "source_snippet": src_v6,
            "claims": [
                {"needle": alloc_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": sink_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
            ],
            "repro_passes": 0,
            "repro_attempts": 5,
            "has_static_invariant": 0,
            "stage_mask": 0x00,
            "telemetry": {
                "severity": "critical",
                "confidence": 0.91,
                "sanitizer_log": "",
                "witness_log": "",
                "analysis_text": "Automated scanner matched sink token inside historical comment block without lexical masking.",
            },
        })

        # --- Variant 7 (FP=0): Properly bounds-guarded safe implementation (must_be_absent guard claim FAILS!) ---
        guarded_block = [lit_s, alloc_s, guard_s, f"    {abort_s}", sink_s]
        src_v7 = wrap_code(guarded_block)
        records.append({
            "case_id": f"{fx_id}-V08-GUARD-PRESENT-FP",
            "fixture_id": fx_id,
            "language": lang,
            "file_path": file_path,
            "vuln_class": vuln_class,
            "label": 0,
            "scenario_kind": "fp_active_guard_present",
            "source_snippet": src_v7,
            "claims": [
                {"needle": sink_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": guard_needle, "span_start": 0, "span_end": 0, "must_be_absent": 1},
            ],
            "repro_passes": 0,
            "repro_attempts": 6,
            "has_static_invariant": 0,
            "stage_mask": 0x00,
            "telemetry": {
                "severity": "high",
                "confidence": 0.86,
                "sanitizer_log": "",
                "witness_log": "",
                "analysis_text": "Scanner claimed missing bounds guard, but active-code absence sweep proves guard is enforced.",
            },
        })

        # --- Variant 8 (Ambiguous Static Hold: 50% upstream-unguarded TP=1, 50% upstream-validated FP=0) ---
        # Positive sink is anchored in active code alongside partial local guards, 0 dynamic runs, no absence proof:
        # calibrated GBDT places these in ACTION_QUARANTINE [0.30, 0.70).
        v8_is_tp = 1 if (fx_i % 2 == 1) else 0
        src_v8 = wrap_code([lit_s, alloc_s, guard_s, f"    {abort_s}", sink_s])
        records.append({
            "case_id": f"{fx_id}-V09-GUARDED-HOLD-{'TP' if v8_is_tp else 'FP'}",
            "fixture_id": fx_id,
            "language": lang,
            "file_path": file_path,
            "vuln_class": vuln_class,
            "label": v8_is_tp,
            "scenario_kind": "ambig_guarded_hold_tp" if v8_is_tp else "ambig_guarded_hold_fp",
            "source_snippet": src_v8,
            "claims": [
                {"needle": alloc_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": sink_needle, "span_start": 0, "span_end": 0, "must_be_absent": 0},
            ],
            "repro_passes": 0,
            "repro_attempts": 0,
            "has_static_invariant": 0,
            "stage_mask": 0x01,
            "telemetry": {
                "severity": "high" if (fx_i % 3 == 0) else "medium",
                "confidence": round(0.52 + 0.05 * (fx_i % 3), 2),
                "sanitizer_log": "",
                "witness_log": "ANCHORED_ACTIVE_SINK_NO_DYNAMIC_RUN",
                "analysis_text": "Sink is present in active bytes, but caller-side range invariant might already constrain input.",
            },
        })

        # --- Variant 9 (FP=0): Unanchored / out-of-window byte-span claim (span_end before sink -> CULL) ---
        src_v9 = wrap_code([lit_s, alloc_s, guard_s, f"    {abort_s}", sink_s])
        records.append({
            "case_id": f"{fx_id}-V10-OUT-OF-SPAN-FP",
            "fixture_id": fx_id,
            "language": lang,
            "file_path": file_path,
            "vuln_class": vuln_class,
            "label": 0,
            "scenario_kind": "fp_out_of_span_window",
            "source_snippet": src_v9,
            "claims": [
                {"needle": sink_needle, "span_start": 0, "span_end": 28, "must_be_absent": 0},
            ],
            "repro_passes": 0,
            "repro_attempts": 4,
            "has_static_invariant": 0,
            "stage_mask": 0x00,
            "telemetry": {
                "severity": "high",
                "confidence": 0.83,
                "sanitizer_log": "",
                "witness_log": "",
                "analysis_text": "Scanner cited line-offset window 0..28, where sink does not occur.",
            },
        })

    return records


def main() -> int:
    out_dir = ROOT / "corpus"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "vericull_benchmark_v4.jsonl"

    records = generate_benchmark_records()
    assert len(records) == 480, f"Expected 480 records, got {len(records)}"

    lines: list[str] = []
    pos_count = 0
    neg_count = 0
    fixtures_seen: set[str] = set()

    for rec in records:
        rec["evidence_origin"] = "synthetic_fixture"
        lang = infer_lang_code(rec["file_path"], rec["language"])
        sw = sweep_needles_aho_corasick(rec["source_snippet"], rec["claims"], lang)
        feats = extract_features_36(rec, sw)
        assert len(feats) == 36

        # Sanity-check scenario physics
        sk = rec["scenario_kind"]
        if int(rec["label"]) == 1:
            assert sw["failed_index"] == -1 and sw["passed_count"] == len(rec["claims"]), f"TP claim failed in {rec['case_id']}"
            pos_count += 1
        else:
            neg_count += 1
        if sk == "fp_comment_shadow_trap":
            assert sw["failed_index"] >= 0 and any(x >= 0 for x in sw["comment_shadow_offsets"]), (
                f"Comment shadow trap did not trigger in {rec['case_id']}"
            )
        if sk == "fp_active_guard_present":
            assert sw["failed_index"] == 1, f"Guard absence claim should fail in {rec['case_id']}"

        fixtures_seen.add(rec["fixture_id"])
        serialized = json.dumps(rec, sort_keys=True, ensure_ascii=False)
        m = FORBIDDEN_RE.search(serialized)
        if m:
            raise RuntimeError(f"Forbidden token '{m.group(0)}' detected in {rec['case_id']}")
        lines.append(serialized)

    payload_bytes = ("\n".join(lines) + "\n").encode("utf-8")
    out_path.write_bytes(payload_bytes)
    digest = hashlib.sha256(payload_bytes).hexdigest()

    print(
        f"OK  Built {out_path.relative_to(ROOT)}: {len(records)} records across {len(fixtures_seen)} fixtures "
        f"(TP={pos_count}, FP={neg_count}, sha256={digest[:16]}...)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
