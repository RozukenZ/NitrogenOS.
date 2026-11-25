//! Stage-57 Verification:
//! 1. **N-Core Net**: Real RFC-793 TCP 3-Way Handshake (`SYN -> SYN+ACK -> ACK`), RFC-1071
//!    TCP Pseudo-Header Checksum, & HTTP/1.1 `GET` request/response codec!
//! 2. **Zero-Copy Shared Memory IPC (`ZeroCopyShmPool`)**: Producer & Consumer share the EXACT
//!    SAME 4 KiB physical memory address (`0 memcpy`!), owner ACL blocks rogue PIDs, & `purge_pid` scrubs RAM!
//! 3. **Time-Travel Crash Snapshot Recorder (`TimeTravelRecorder`)** + QEMU GDB script (`n7-debug-qemu.ps1`)
//!    + CLI commands (`http-get`, `shm-demo`, `tt-debug`)!

use n7_abi::{N7Syscall, N7_STATUS_OK};
use n_core::debug::NTimeTravel;
use n_core::ipc::NShmChannel;
use n_core::net::NSocket;
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::debug::timetravel::TimeTravelRecorder;
use nitrogen_kernel::ipc::shm::{ShmError, ZeroCopyShmPool, SHM_PAGE_BYTES};
use nitrogen_kernel::net::tcp::{
    build_http_get_request, build_ipv4_tcp_frame, parse_http_response, parse_inbound_tcp,
    TcpClientState, TcpConnState, HTTP_PORT, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH,
    TCP_FLAG_SYN,
};
use nitrogen_kernel::net::Ipv4Addr;
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};

#[test]
fn stage57_real_tcp_three_way_handshake_checksum_and_http_1_1_round_trip() {
    let phone_mac = [0x52, 0x54, 0x00, 0x4E, 0x4F, 0x53];
    let gw_mac = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
    let server_ip = Ipv4Addr([93, 184, 216, 34]); // example.com
    let local_port = 56123u16;

    let mut client = TcpClientState::new(
        phone_mac,
        gw_mac,
        Ipv4Addr::PHONE_DEFAULT,
        server_ip,
        local_port,
        HTTP_PORT,
        0x1000_0000,
    );
    assert_eq!(client.state, TcpConnState::Closed);

    // 1. Client -> SYN (`Closed -> SynSent`)
    let mut syn_frame = [0u8; 128];
    let syn_len = client.build_syn(&mut syn_frame).expect("SYN built");
    assert_eq!(client.state, TcpConnState::SynSent);
    let syn_parsed = parse_inbound_tcp(&syn_frame[..syn_len], HTTP_PORT).expect("valid SYN checksum");
    assert_eq!(syn_parsed.flags, TCP_FLAG_SYN);
    assert_eq!(syn_parsed.seq_num, 0x1000_0000);

    // 2. Server -> SYN+ACK (`ack = 0x1000_0001`), Client -> ACK (`SynSent -> Established`)!
    let mut syn_ack_frame = [0u8; 128];
    let sa_len = build_ipv4_tcp_frame(
        gw_mac,
        phone_mac,
        server_ip,
        Ipv4Addr::PHONE_DEFAULT,
        HTTP_PORT,
        local_port,
        0x2000_0000,
        0x1000_0001,
        TCP_FLAG_SYN | TCP_FLAG_ACK,
        16384,
        &[],
        &mut syn_ack_frame,
    )
    .unwrap();
    let sa_seg = parse_inbound_tcp(&syn_ack_frame[..sa_len], local_port).expect("valid SYN+ACK");
    let mut ack_frame = [0u8; 128];
    let ack_len = client
        .on_syn_ack_build_ack(&sa_seg, &mut ack_frame)
        .expect("ACK built");
    assert_eq!(client.state, TcpConnState::Established);
    let ack_parsed = parse_inbound_tcp(&ack_frame[..ack_len], HTTP_PORT).expect("valid ACK");
    assert_eq!(ack_parsed.flags, TCP_FLAG_ACK);
    assert_eq!(ack_parsed.ack_num, 0x2000_0001);

    // 3. Client -> HTTP/1.1 GET (`PSH+ACK`)
    let mut http_req = [0u8; 256];
    let req_len = build_http_get_request("example.com", "/", &mut http_req).unwrap();
    assert!(core::str::from_utf8(&http_req[..req_len])
        .unwrap()
        .starts_with("GET / HTTP/1.1\r\nHost: example.com"));
    let mut get_frame = [0u8; 512];
    let get_len = client.build_data(&http_req[..req_len], &mut get_frame).unwrap();
    let get_seg = parse_inbound_tcp(&get_frame[..get_len], HTTP_PORT).expect("valid HTTP GET TCP");
    assert_eq!(get_seg.flags, TCP_FLAG_PSH | TCP_FLAG_ACK);
    assert_eq!(get_seg.payload.len(), req_len);

    // Corrupting 1 bit in TCP frame MUST be caught by RFC-1071 pseudo-header checksum!
    get_frame[get_len - 1] ^= 0x01;
    assert!(parse_inbound_tcp(&get_frame[..get_len], HTTP_PORT).is_none());

    // 4. Server -> HTTP/1.1 200 OK + FIN -> Client ACKs and transitions to `Closed`!
    let raw_http_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nHello from NitrogenOS TCP!";
    let mut srv_frame = [0u8; 512];
    let srv_len = build_ipv4_tcp_frame(
        gw_mac,
        phone_mac,
        server_ip,
        Ipv4Addr::PHONE_DEFAULT,
        HTTP_PORT,
        local_port,
        0x2000_0001,
        client.local_seq,
        TCP_FLAG_PSH | TCP_FLAG_ACK | TCP_FLAG_FIN,
        16384,
        raw_http_resp,
        &mut srv_frame,
    )
    .unwrap();
    let srv_seg = parse_inbound_tcp(&srv_frame[..srv_len], local_port).expect("valid server HTTP");
    let parsed_http = parse_http_response(srv_seg.payload).expect("valid HTTP/1.1 response");
    assert_eq!(parsed_http.status_code, 200);
    assert_eq!(parsed_http.body_str(), "Hello from NitrogenOS TCP!");

    let mut fin_ack = [0u8; 128];
    assert!(client.on_data_build_ack(&srv_seg, &mut fin_ack).is_some());
    assert_eq!(client.state, TcpConnState::Closed);
}

#[test]
fn stage57_zero_copy_shared_memory_ipc_shares_exact_physical_address_and_enforces_acl() {
    let mut pool = ZeroCopyShmPool::new();
    let cam_pid = ProcessId(101);
    let ai_pid = ProcessId(104);
    let spy_pid = ProcessId(777);

    // 1. Producer creates 4 KiB page-aligned SHM region and writes directly in-place (`0 memcpy`)!
    let desc = pool.create(cam_pid).expect("SHM created");
    assert_eq!(desc.phys_addr % SHM_PAGE_BYTES, 0);
    assert_eq!(pool.active_regions(), 1);

    let msg = b"RK3588S_ZERO_COPY_FRAME_4K_BUFFER";
    let producer_ptr = {
        let w = pool.writer_slice_mut(cam_pid, desc.shm_id).unwrap();
        w[64..64 + msg.len()].copy_from_slice(msg);
        unsafe { w.as_ptr().add(64) as usize }
    };

    // 2. Unauthorized spy PID MUST be rejected before & after commit!
    assert_eq!(pool.attach(spy_pid, desc.shm_id), Err(ShmError::UnauthorizedPeer));
    assert_eq!(
        pool.commit_zero_copy(spy_pid, desc.shm_id, 64, msg.len() as u16),
        Err(ShmError::UnauthorizedPeer)
    );

    // 3. Owner grants ACL to `ai_pid` & commits `(offset=64, len=33)` with ZERO data copy!
    pool.grant_peer(cam_pid, desc.shm_id, ai_pid).unwrap();
    let committed = pool
        .commit_zero_copy(cam_pid, desc.shm_id, 64, msg.len() as u16)
        .unwrap();
    assert_eq!(committed.generation, 1);
    assert_eq!(committed.phys_addr, producer_ptr);

    // 4. Consumer reads directly from the EXACT SAME physical memory address (`read_ptr == producer_ptr`)!
    let (rslice, rdesc) = pool.reader_slice(ai_pid, desc.shm_id).unwrap();
    assert_eq!(rslice, msg);
    assert_eq!(rdesc.phys_addr, producer_ptr);
    assert_eq!(rslice.as_ptr() as usize, producer_ptr);
    assert_eq!(pool.total_zero_copy_commits(), 1);

    // 5. `purge_pid(cam_pid)` atomically zero-scrubs & releases the SHM page!
    assert_eq!(pool.purge_pid(cam_pid), 1);
    assert_eq!(pool.active_regions(), 0);
    assert_eq!(pool.reader_slice(ai_pid, desc.shm_id), Err(ShmError::NotFound));
}

#[test]
fn stage57_timetravel_debugger_rewind_root_cause_sdk_wrappers_and_cli() {
    let mut tt = TimeTravelRecorder::new();
    let pid = ProcessId(108);
    let clean = TimeTravelRecorder::digest_memory(b"STACK_CLEAN_V1");
    let corrupted = TimeTravelRecorder::digest_memory(b"STACK_OVERFLOW_BAD");

    tt.record_checkpoint(pid, 0x40_0000, 0x50_0FF0, 1, 0, 0x0100, 0, clean, "BOOT");
    tt.record_checkpoint(pid, 0x40_0020, 0x50_0FC0, 2, 0, 0x0110, 0, clean, "RENDER_1");
    tt.record_checkpoint(pid, 0x40_0048, 0x50_0F80, 3, 0, 0x0130, 0, corrupted, "BAD_WRITE");
    tt.record_checkpoint(pid, 0x40_0050, 0x50_0F80, 0x4008_0000, 0, 0, 0x24, corrupted, "MMU_ABORT");

    assert_eq!(tt.stored_count(), 4);
    let latest = tt.current().unwrap();
    assert!(latest.is_fault());
    assert_eq!(latest.tag_str(), "MMU_ABORT");

    // Rewind 2 steps back to `RENDER_1`, then step forward 1 to `BAD_WRITE`!
    let cp_back = tt.rewind(2).unwrap();
    assert_eq!(cp_back.tag_str(), "RENDER_1");
    assert_eq!(cp_back.mem_digest, clean);
    let cp_fwd = tt.step_forward(1).unwrap();
    assert_eq!(cp_fwd.tag_str(), "BAD_WRITE");
    assert_eq!(cp_fwd.mem_digest, corrupted);

    // Root-cause drift finder pinpoints `BAD_WRITE` (seq=3) BEFORE the final crash (`MMU_ABORT`)!
    let root_cause = tt.find_first_memory_corruption(clean).unwrap();
    assert_eq!(root_cause.seq, 3);
    assert_eq!(root_cause.tag_str(), "BAD_WRITE");

    // Verify N7 Kit SDK wrappers + syscall enum round-trip + GDB launcher script exists!
    assert_eq!(N7Syscall::from_raw(0x0137), Some(N7Syscall::ShmCreate));
    assert_eq!(N7Syscall::from_raw(0x0138), Some(N7Syscall::ShmAttach));
    assert_eq!(N7Syscall::from_raw(0x0139), Some(N7Syscall::ShmCommitZeroCopy));
    assert_eq!(N7Syscall::from_raw(0x0155), Some(N7Syscall::DebugSnapshot));
    let shm = NShmChannel::create().unwrap();
    assert_eq!(shm.commit_zero_copy(0, 64), N7_STATUS_OK);
    let _sock = NSocket::open_tcp().unwrap();
    assert_eq!(NTimeTravel::snapshot(1, clean), N7_STATUS_OK);

    let gdb_script = include_str!("../../scripts/n7-debug-qemu.ps1");
    assert!(gdb_script.contains("tcp::${GdbPort}"));
    assert!(gdb_script.contains("calculator-el0"));

    // Verify all 3 new Stage-57 shell commands execute cleanly!
    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("http-get example.com", &boot, 1), ShellAction::Continue);
    assert_eq!(dispatch_command("http-get steal-otp.xyz", &boot, 1), ShellAction::Continue);
    assert_eq!(dispatch_command("shm-demo", &boot, 1), ShellAction::Continue);
    assert_eq!(dispatch_command("tt-debug", &boot, 1), ShellAction::Continue);
}
