// BLACK SIGNAL -- UI Sound Engine
//
// Every sound here is synthesised at runtime with the Web Audio API (short
// oscillator/noise bursts) -- there are no audio files to ship or fetch, which
// keeps this tiny and works offline. Nothing plays until the user has
// interacted with the page at least once (browsers block audio before a user
// gesture anyway, and the product rule is: never autoplay sound on load).

export type SoundKind =
  | 'click' | 'nav' | 'scan_start' | 'scan_stage' | 'scan_success' | 'scan_warning'
  | 'success' | 'error' | 'notify';

export interface ExperienceSettings {
  sound: boolean;
  volume: number; // 0..1
  notifySound: boolean;
  anim: boolean;
}

const STORAGE_KEY = 'bs_experience_v1';

const DEFAULTS: ExperienceSettings = { sound: true, volume: 0.5, notifySound: true, anim: true };

function load(): ExperienceSettings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...DEFAULTS };
    const parsed = JSON.parse(raw);
    return { ...DEFAULTS, ...parsed };
  } catch { return { ...DEFAULTS }; }
}

let settings: ExperienceSettings = load();
const listeners = new Set<(s: ExperienceSettings) => void>();

export function getSettings(): ExperienceSettings { return settings; }

export function setSettings(patch: Partial<ExperienceSettings>) {
  settings = { ...settings, ...patch };
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(settings)); } catch { /* best-effort */ }
  listeners.forEach((fn) => fn(settings));
  applyAnimClass();
}

export function subscribe(fn: (s: ExperienceSettings) => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function applyAnimClass() {
  if (typeof document === 'undefined') return;
  document.documentElement.dataset.anim = settings.anim ? 'on' : 'off';
}
applyAnimClass();

// --- Web Audio synthesis -----------------------------------------------

let ctx: AudioContext | null = null;
function audio(): AudioContext | null {
  if (typeof window === 'undefined') return null;
  const Ctor = window.AudioContext || (window as any).webkitAudioContext;
  if (!Ctor) return null;
  if (!ctx) ctx = new Ctor();
  if (ctx.state === 'suspended') ctx.resume().catch(() => { /* ignore */ });
  return ctx;
}

// One gesture anywhere on the page unlocks audio (autoplay policies block
// sound before this regardless, so this just primes the context early).
let unlocked = false;
function unlockOnGesture() {
  if (unlocked) return;
  unlocked = true;
  audio();
  window.removeEventListener('pointerdown', unlockOnGesture);
  window.removeEventListener('keydown', unlockOnGesture);
}
if (typeof window !== 'undefined') {
  window.addEventListener('pointerdown', unlockOnGesture, { once: true });
  window.addEventListener('keydown', unlockOnGesture, { once: true });
}

interface Tone { freq: number; dur: number; type?: OscillatorType; gain?: number; delay?: number; }

// Short, deliberate tonal recipes per event -- futuristic beeps / tactical
// clicks rather than anything musical or playful.
const RECIPES: Record<SoundKind, Tone[]> = {
  click: [{ freq: 1800, dur: 0.02, type: 'square', gain: 0.18 }],
  nav: [{ freq: 900, dur: 0.05, type: 'sine', gain: 0.16 }, { freq: 1500, dur: 0.04, type: 'sine', gain: 0.1, delay: 0.04 }],
  scan_start: [{ freq: 300, dur: 0.08, type: 'sawtooth', gain: 0.14 }, { freq: 600, dur: 0.1, type: 'sawtooth', gain: 0.14, delay: 0.08 }, { freq: 1200, dur: 0.12, type: 'sine', gain: 0.12, delay: 0.18 }],
  scan_stage: [{ freq: 2200, dur: 0.015, type: 'square', gain: 0.1 }],
  scan_success: [{ freq: 700, dur: 0.09, type: 'sine', gain: 0.16 }, { freq: 1050, dur: 0.09, type: 'sine', gain: 0.16, delay: 0.09 }, { freq: 1400, dur: 0.14, type: 'sine', gain: 0.18, delay: 0.18 }],
  scan_warning: [{ freq: 520, dur: 0.1, type: 'sawtooth', gain: 0.2 }, { freq: 420, dur: 0.14, type: 'sawtooth', gain: 0.2, delay: 0.12 }],
  success: [{ freq: 1000, dur: 0.07, type: 'sine', gain: 0.16 }, { freq: 1500, dur: 0.09, type: 'sine', gain: 0.16, delay: 0.07 }],
  error: [{ freq: 300, dur: 0.16, type: 'square', gain: 0.18 }],
  notify: [{ freq: 1300, dur: 0.05, type: 'sine', gain: 0.14 }, { freq: 1700, dur: 0.06, type: 'sine', gain: 0.14, delay: 0.06 }],
};

function playTone(ac: AudioContext, t: Tone, master: number) {
  const start = ac.currentTime + (t.delay || 0);
  const osc = ac.createOscillator();
  const gain = ac.createGain();
  osc.type = t.type || 'sine';
  osc.frequency.value = t.freq;
  const peak = (t.gain ?? 0.15) * master;
  gain.gain.setValueAtTime(0, start);
  gain.gain.linearRampToValueAtTime(peak, start + 0.005);
  gain.gain.exponentialRampToValueAtTime(0.0001, start + t.dur);
  osc.connect(gain).connect(ac.destination);
  osc.start(start);
  osc.stop(start + t.dur + 0.02);
}

/** Play a short synthesised UI sound, respecting the user's sound settings. */
export function playSound(kind: SoundKind) {
  const isNotify = kind === 'notify' || kind === 'scan_warning';
  if (!settings.sound) return;
  if (isNotify && !settings.notifySound) return;
  const ac = audio();
  if (!ac) return;
  const recipe = RECIPES[kind];
  if (!recipe) return;
  for (const tone of recipe) playTone(ac, tone, settings.volume);
}
