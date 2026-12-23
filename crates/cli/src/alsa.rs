//! The few functions of ALSA's library that [`crate::sound`] needs. Loaded
//! while running, because the same program also runs where there is none.

use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CStr, CString};

type P = *mut c_void;

macro_rules! functions {
    ($($name:ident: fn($($a:ty),*) $(-> $r:ty)?;)*) => {
        #[allow(non_snake_case)]
        struct Functions { $($name: unsafe extern "C" fn($($a),*) $(-> $r)?,)* }
        impl Functions {
            fn load() -> Result<Self, String> {
                // SAFETY: loading a system library, once.
                let lib = unsafe { libc::dlopen(c"libasound.so.2".as_ptr(), libc::RTLD_NOW) };
                if lib.is_null() { return Err("libasound.so.2 is not here".into()); }
                Ok(Functions { $($name: {
                    let n = concat!(stringify!($name), "\0");
                    // SAFETY: a terminated name; the types are those of alsa/asoundlib.h.
                    unsafe {
                        let f = libc::dlsym(lib, n.as_ptr().cast());
                        if f.is_null() { return Err(format!("libasound lacks {}", stringify!($name))); }
                        std::mem::transmute::<P, unsafe extern "C" fn($($a),*) $(-> $r)?>(f)
                    }
                },)* })
            }
        }
    };
}

functions! {
    snd_pcm_open: fn(*mut P, *const c_char, c_int, c_int) -> c_int;
    snd_pcm_set_params: fn(P, c_int, c_int, c_uint, c_uint, c_int, c_uint) -> c_int;
    snd_pcm_writei: fn(P, *const c_void, c_ulong) -> c_long;
    snd_pcm_readi: fn(P, *mut c_void, c_ulong) -> c_long;
    snd_pcm_start: fn(P) -> c_int;
    snd_pcm_recover: fn(P, c_int, c_int) -> c_int;
    snd_pcm_delay: fn(P, *mut c_long) -> c_int;
    snd_pcm_drain: fn(P) -> c_int;
    snd_pcm_close: fn(P) -> c_int;
    snd_strerror: fn(c_int) -> *const c_char;
    snd_use_case_mgr_open: fn(*mut P, *const c_char) -> c_int;
    snd_use_case_mgr_close: fn(P) -> c_int;
    snd_use_case_get_list: fn(P, *const c_char, *mut *mut *const c_char) -> c_int;
    snd_use_case_free_list: fn(*mut *const c_char, c_int) -> c_int;
    snd_use_case_get: fn(P, *const c_char, *mut *const c_char) -> c_int;
    snd_use_case_set: fn(P, *const c_char, *const c_char) -> c_int;
    snd_ctl_open: fn(*mut P, *const c_char, c_int) -> c_int;
    snd_ctl_close: fn(P) -> c_int;
    snd_ctl_elem_id_malloc: fn(*mut P) -> c_int;
    snd_ctl_elem_id_free: fn(P);
    snd_ctl_elem_id_set_interface: fn(P, c_int);
    snd_ctl_elem_id_set_name: fn(P, *const c_char);
    snd_ctl_elem_value_malloc: fn(*mut P) -> c_int;
    snd_ctl_elem_value_free: fn(P);
    snd_ctl_elem_value_set_id: fn(P, P);
    snd_ctl_elem_read: fn(P, P) -> c_int;
    snd_ctl_elem_value_get_boolean: fn(P, c_uint) -> c_int;
    snd_mixer_open: fn(*mut P, c_int) -> c_int;
    snd_mixer_attach: fn(P, *const c_char) -> c_int;
    snd_mixer_selem_register: fn(P, P, P) -> c_int;
    snd_mixer_load: fn(P) -> c_int;
    snd_mixer_first_elem: fn(P) -> P;
    snd_mixer_elem_next: fn(P) -> P;
    snd_mixer_close: fn(P) -> c_int;
    snd_mixer_selem_get_name: fn(P) -> *const c_char;
    snd_mixer_selem_has_playback_switch: fn(P) -> c_int;
    snd_mixer_selem_set_playback_switch_all: fn(P, c_int) -> c_int;
    snd_mixer_selem_has_playback_volume: fn(P) -> c_int;
    snd_mixer_selem_set_playback_dB_all: fn(P, c_long, c_int) -> c_int;
    snd_mixer_selem_get_playback_volume_range: fn(P, *mut c_long, *mut c_long) -> c_int;
    snd_mixer_selem_set_playback_volume_all: fn(P, c_long) -> c_int;
    snd_mixer_selem_has_capture_switch: fn(P) -> c_int;
    snd_mixer_selem_set_capture_switch_all: fn(P, c_int) -> c_int;
    snd_mixer_selem_has_capture_volume: fn(P) -> c_int;
    snd_mixer_selem_set_capture_dB_all: fn(P, c_long, c_int) -> c_int;
    snd_mixer_selem_get_capture_volume_range: fn(P, *mut c_long, *mut c_long) -> c_int;
    snd_mixer_selem_set_capture_volume_all: fn(P, c_long) -> c_int;
}

pub struct Alsa(Functions);

fn c(s: &str) -> CString { CString::new(s.replace('\0', "")).expect("no nul left") }

/// SAFETY: null, or a string as C has them.
unsafe fn text(p: *const c_char) -> String {
    if p.is_null() { String::new() } else { unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned() }
}

/// An open output or input. SAFETY of every call below: live handles made by the
/// library, used by one thread, freed once.
pub struct Pcm {
    a: &'static Alsa,
    h: P,
    /// How often it ran dry, or over, which is heard as a click.
    pub gaps: u32,
}

/// A card's profile: its outputs, and the mixer settings each one needs.
pub struct Profile { a: &'static Alsa, h: P }

impl Alsa {
    pub fn load() -> Result<&'static Alsa, String> {
        Functions::load().map(|f| &*Box::leak(Box::new(Alsa(f))))
    }

    fn check(&self, what: &str, rc: c_int) -> Result<(), String> {
        if rc >= 0 { return Ok(()); }
        Err(format!("{what}: {}", unsafe { text((self.0.snd_strerror)(rc)) }))
    }

    /// Never blocks. `sample` is 2 or 4 bytes.
    pub fn open(&'static self, name: &str, record: bool, rate: u32, channels: u32, sample: u32, latency_us: u32) -> Result<Pcm, String> {
        const NONBLOCK: c_int = 1;
        const RW_INTERLEAVED: c_int = 3;
        let format = if sample == 4 { 10 } else { 2 }; // S32_LE, S16_LE
        let mut h = std::ptr::null_mut();
        self.check(name, unsafe { (self.0.snd_pcm_open)(&mut h, c(name).as_ptr(), c_int::from(record), NONBLOCK) })?;
        let pcm = Pcm { a: self, h, gaps: 0 };
        self.check(name, unsafe { (self.0.snd_pcm_set_params)(h, format, RW_INTERLEAVED, channels, rate, 1, latency_us) })?;
        // Playing starts by itself once there is enough to play.
        if record { self.check(name, unsafe { (self.0.snd_pcm_start)(h) })?; }
        Ok(pcm)
    }

    /// Fails for a card without one, which is common.
    pub fn profile(&'static self, card: u32) -> Option<Profile> {
        let mut h = std::ptr::null_mut();
        let rc = unsafe { (self.0.snd_use_case_mgr_open)(&mut h, c(&format!("hw:{card}")).as_ptr()) };
        (rc == 0).then(|| Profile { a: self, h })
    }

    /// Is something plugged into this socket? None if there is no telling.
    pub fn jack(&self, card: u32, name: &str) -> Option<bool> {
        const IFACE_CARD: c_int = 0;
        let f = &self.0;
        unsafe {
            let (mut ctl, mut id, mut v) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
            if (f.snd_ctl_open)(&mut ctl, c(&format!("hw:{card}")).as_ptr(), 0) < 0 { return None; }
            let mut on = None;
            if (f.snd_ctl_elem_id_malloc)(&mut id) >= 0 {
                if (f.snd_ctl_elem_value_malloc)(&mut v) >= 0 {
                    (f.snd_ctl_elem_id_set_interface)(id, IFACE_CARD);
                    (f.snd_ctl_elem_id_set_name)(id, c(name).as_ptr());
                    (f.snd_ctl_elem_value_set_id)(v, id);
                    if (f.snd_ctl_elem_read)(ctl, v) >= 0 { on = Some((f.snd_ctl_elem_value_get_boolean)(v, 0) != 0); }
                    (f.snd_ctl_elem_value_free)(v);
                }
                (f.snd_ctl_elem_id_free)(id);
            }
            (f.snd_ctl_close)(ctl);
            on
        }
    }

    /// Cards start muted. Unmute these controls and set them to 0 dB: how
    /// loud it is, is for the guest to decide.
    pub fn unmute(&self, card: u32, record: bool, wanted: impl Fn(&str) -> bool) {
        let f = &self.0;
        let null = std::ptr::null_mut();
        unsafe {
            let mut m = null;
            if (f.snd_mixer_open)(&mut m, 0) < 0 { return; }
            if (f.snd_mixer_attach)(m, c(&format!("hw:{card}")).as_ptr()) >= 0
                && (f.snd_mixer_selem_register)(m, null, null) >= 0 && (f.snd_mixer_load)(m) >= 0
            {
                let mut e = (f.snd_mixer_first_elem)(m);
                while !e.is_null() {
                    let wanted = wanted(&text((f.snd_mixer_selem_get_name)(e)));
                    if wanted && record {
                        if (f.snd_mixer_selem_has_capture_switch)(e) != 0 { (f.snd_mixer_selem_set_capture_switch_all)(e, 1); }
                        if (f.snd_mixer_selem_has_capture_volume)(e) != 0 && (f.snd_mixer_selem_set_capture_dB_all)(e, 0, -1) < 0 {
                            let (mut low, mut high) = (0, 0);
                            (f.snd_mixer_selem_get_capture_volume_range)(e, &mut low, &mut high);
                            (f.snd_mixer_selem_set_capture_volume_all)(e, high);
                        }
                    } else if wanted {
                        if (f.snd_mixer_selem_has_playback_switch)(e) != 0 { (f.snd_mixer_selem_set_playback_switch_all)(e, 1); }
                        if (f.snd_mixer_selem_has_playback_volume)(e) != 0 && (f.snd_mixer_selem_set_playback_dB_all)(e, 0, -1) < 0 {
                            let (mut low, mut high) = (0, 0);
                            (f.snd_mixer_selem_get_playback_volume_range)(e, &mut low, &mut high);
                            (f.snd_mixer_selem_set_playback_volume_all)(e, high);
                        }
                    }
                    e = (f.snd_mixer_elem_next)(e);
                }
            }
            (f.snd_mixer_close)(m);
        }
    }
}

impl Pcm {
    /// Frames taken; 0 if it is full.
    pub fn write(&mut self, data: &[u8], frame: usize) -> Result<usize, String> {
        let f = &self.a.0;
        for _ in 0..2 {
            let n = unsafe { (f.snd_pcm_writei)(self.h, data.as_ptr().cast(), (data.len() / frame) as c_ulong) };
            if n >= 0 { return Ok(n as usize); }
            if n as c_int == -libc::EAGAIN { return Ok(0); }
            // It ran dry, or the machine slept.
            self.gaps += 1;
            self.a.check("write", unsafe { (f.snd_pcm_recover)(self.h, n as c_int, 1) })?;
        }
        Ok(0)
    }

    /// Frames recorded; 0 if there are no new ones.
    pub fn read(&mut self, data: &mut [u8], frame: usize) -> Result<usize, String> {
        let f = &self.a.0;
        let n = unsafe { (f.snd_pcm_readi)(self.h, data.as_mut_ptr().cast(), (data.len() / frame) as c_ulong) };
        if n >= 0 { return Ok(n as usize); }
        if n as c_int == -libc::EAGAIN { return Ok(0); }
        self.gaps += 1;
        self.a.check("read", unsafe { (f.snd_pcm_recover)(self.h, n as c_int, 1) })?;
        self.a.check("read", unsafe { (f.snd_pcm_start)(self.h) })?;
        Ok(0)
    }

    /// Frames taken and not yet heard.
    pub fn delay(&mut self) -> usize {
        let mut d = 0;
        if unsafe { (self.a.0.snd_pcm_delay)(self.h, &mut d) } < 0 { return 0; }
        d.max(0) as usize
    }

    /// Play out what there is. Returns at once.
    pub fn finish(&mut self) {
        unsafe { (self.a.0.snd_pcm_drain)(self.h) };
    }
}

impl Drop for Pcm {
    fn drop(&mut self) { unsafe { (self.a.0.snd_pcm_close)(self.h) }; }
}

impl Profile {
    /// A list of names, each with a comment that is dropped.
    pub fn list(&self, what: &str) -> Vec<String> {
        let mut l = std::ptr::null_mut();
        unsafe {
            let n = (self.a.0.snd_use_case_get_list)(self.h, c(what).as_ptr(), &mut l);
            if n <= 0 { return Vec::new(); }
            let v = (0..n as usize).step_by(2).map(|i| text(*l.add(i))).collect();
            (self.a.0.snd_use_case_free_list)(l, n);
            v
        }
    }

    pub fn get(&self, what: &str) -> Option<String> {
        let mut v = std::ptr::null();
        unsafe {
            if (self.a.0.snd_use_case_get)(self.h, c(what).as_ptr(), &mut v) < 0 || v.is_null() { return None; }
            let s = text(v);
            libc::free(v as P);
            Some(s)
        }
    }

    pub fn set(&self, what: &str, value: Option<&str>) -> Result<(), String> {
        let value = value.map(c);
        let v = value.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
        self.a.check(what, unsafe { (self.a.0.snd_use_case_set)(self.h, c(what).as_ptr(), v) })
    }
}

impl Drop for Profile {
    fn drop(&mut self) { unsafe { (self.a.0.snd_use_case_mgr_close)(self.h) }; }
}
