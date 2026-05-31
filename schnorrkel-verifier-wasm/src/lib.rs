#![no_std]

use core::panic::PanicInfo;
use schnorrkel::{PublicKey, signing_context, vrf::VRFPreOut, vrf::VRFProof};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

static mut PK_BUFFER: [u8; 32] = [0; 32];
static mut OUTPUT_BUFFER: [u8; 32] = [0; 32];
static mut PROOF_BUFFER: [u8; 64] = [0; 64];
static mut INPUT_BUFFER: [u8; 512] = [0; 512]; // Support up to 512 bytes input

#[no_mangle]
pub unsafe extern "C" fn get_pk_ptr() -> *mut u8 {
    PK_BUFFER.as_mut_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn get_output_ptr() -> *mut u8 {
    OUTPUT_BUFFER.as_mut_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn get_proof_ptr() -> *mut u8 {
    PROOF_BUFFER.as_mut_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn get_input_ptr() -> *mut u8 {
    INPUT_BUFFER.as_mut_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn verify_vrf(input_len: usize) -> i32 {
    let pk_bytes = unsafe { &PK_BUFFER };
    let output_bytes = unsafe { &OUTPUT_BUFFER };
    let proof_bytes = unsafe { &PROOF_BUFFER };
    let input_bytes = unsafe { &INPUT_BUFFER[..input_len] };

    let Ok(public_key) = PublicKey::from_bytes(pk_bytes) else { return 0; };
    let Ok(vrf_preout) = VRFPreOut::from_bytes(output_bytes) else { return 0; };
    let Ok(vrf_proof) = VRFProof::from_bytes(proof_bytes) else { return 0; };

    let ctx = signing_context(b"coin-toss-vrf");
    let transcript = ctx.bytes(input_bytes);

    if public_key
        .vrf_verify(transcript, &vrf_preout, &vrf_proof)
        .is_ok()
    {
        1
    } else {
        0
    }
}
