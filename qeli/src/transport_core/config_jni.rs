//! Portable JNI seam: host JVM conformance executes the same Rust code as Android.
use jni::{
    jni_str,
    objects::{JByteArray, JClass},
    sys::jbyteArray,
    Env, EnvUnowned, Outcome,
};

// Keep the JNI attachment scoped to the Java call and preserve the existing
// per-entry-point panic fallback. Only EnvUnowned crosses the FFI boundary.
pub(super) fn with_jni_env<'local, T>(
    mut env: EnvUnowned<'local>,
    fallback: T,
    operation: impl FnOnce(&mut Env<'local>) -> T,
) -> T {
    match env
        .with_env(|env| Ok::<_, jni::errors::Error>(operation(env)))
        .into_outcome()
    {
        Outcome::Ok(value) => value,
        Outcome::Err(_) | Outcome::Panic(_) => fallback,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_qeli_ConfigCore_nativeRequest<'local>(
    env: EnvUnowned<'local>,
    _: JClass<'local>,
    input: JByteArray<'local>,
) -> jbyteArray {
    with_jni_env(env, std::ptr::null_mut(), |env| {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let length = input.len(env).ok()?;
            if length > crate::config::editor::MAX_REQUEST {
                return None;
            }
            let bytes = zeroize::Zeroizing::new(env.convert_byte_array(input).ok()?);
            let response = zeroize::Zeroizing::new(crate::config::editor::request(&bytes));
            env.byte_array_from_slice(&response)
                .ok()
                .map(|a| a.into_raw())
        }));
        result.ok().flatten().unwrap_or_else(|| {
            let _ = env.throw_new(
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("native configuration request failed"),
            );
            std::ptr::null_mut()
        })
    })
}
