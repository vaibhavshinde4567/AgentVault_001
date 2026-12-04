import { useEffect, useRef, useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Film,
  Maximize2,
  Pause,
  Play,
  RotateCcw,
  Video,
} from 'lucide-react';
import {
  parseWalkthroughVideoSource,
  VIDEO_CHAPTERS,
  VIDEO_STORYBOARD,
  WALKTHROUGH_VIDEO_STORAGE_KEY,
} from '../../data/demoCenterData';

const ENV_VIDEO_URL = (import.meta.env.VITE_WALKTHROUGH_VIDEO_URL as string | undefined) ?? '';

export function VideoCenterPanel() {
  const [overrideUrl, setOverrideUrl] = useState<string>(() => {
    if (typeof window === 'undefined') return '';
    return window.localStorage.getItem(WALKTHROUGH_VIDEO_STORAGE_KEY) ?? '';
  });
  const [urlInput, setUrlInput] = useState<string>(overrideUrl || ENV_VIDEO_URL);
  const [urlError, setUrlError] = useState<string | null>(null);
  const [activeChapterSeconds, setActiveChapterSeconds] = useState<number>(0);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [showStoryboard, setShowStoryboard] = useState<boolean>(true);
  const [copiedScript, setCopiedScript] = useState<boolean>(false);
  const [showConfig, setShowConfig] = useState<boolean>(false);

  const playerContainerRef = useRef<HTMLDivElement | null>(null);
  const videoElRef = useRef<HTMLVideoElement | null>(null);

  const effectiveRawUrl = overrideUrl.trim() || ENV_VIDEO_URL.trim();
  const parsed = parseWalkthroughVideoSource(effectiveRawUrl);

  useEffect(() => {
    if (parsed.kind === 'invalid') {
      setUrlError(parsed.error);
    } else {
      setUrlError(null);
    }
  }, [parsed]);

  const handleApplyUrl = () => {
    const trimmed = urlInput.trim();
    const check = parseWalkthroughVideoSource(trimmed);
    if (check.kind === 'invalid') {
      setUrlError(check.error);
      return;
    }
    setUrlError(null);
    setOverrideUrl(trimmed);
    if (typeof window !== 'undefined') {
      if (trimmed) {
        window.localStorage.setItem(WALKTHROUGH_VIDEO_STORAGE_KEY, trimmed);
      } else {
        window.localStorage.removeItem(WALKTHROUGH_VIDEO_STORAGE_KEY);
      }
    }
    setActiveChapterSeconds(0);
  };

  const handleClearOverride = () => {
    setOverrideUrl('');
    setUrlInput(ENV_VIDEO_URL);
    setUrlError(null);
    if (typeof window !== 'undefined') {
      window.localStorage.removeItem(WALKTHROUGH_VIDEO_STORAGE_KEY);
    }
  };

  const handleTogglePlayPause = async () => {
    const v = videoElRef.current;
    if (!v) return;
    if (v.paused) {
      await v.play();
      setIsPlaying(true);
    } else {
      v.pause();
      setIsPlaying(false);
    }
  };

  const handleFullscreen = async () => {
    const target = playerContainerRef.current ?? videoElRef.current;
    if (!target) return;
    if (document.fullscreenElement) {
      await document.exitFullscreen();
    } else if (target.requestFullscreen) {
      await target.requestFullscreen();
    }
  };

  const handleJumpChapter = (seconds: number) => {
    setActiveChapterSeconds(seconds);
    if (parsed.kind === 'mp4' && videoElRef.current) {
      videoElRef.current.currentTime = seconds;
      void videoElRef.current.play().then(() => setIsPlaying(true)).catch(() => {});
    }
  };

  const handleCopyScript = async () => {
    const scriptText = VIDEO_STORYBOARD.map(
      (s) =>
        `[${s.timestamp}] Scene ${s.scene}: ${s.featureDemonstrated}\nScreen: ${s.screenAction}\nNarration: "${s.narration}"\nExpected output: ${s.expectedOutput}`
    ).join('\n\n');
    try {
      await navigator.clipboard.writeText(scriptText);
      setCopiedScript(true);
      window.setTimeout(() => setCopiedScript(false), 2000);
    } catch {
      // Clipboard blocked in restricted browser frame
    }
  };

  const youtubeSrc =
    parsed.kind === 'youtube'
      ? `${parsed.embedUrl}${activeChapterSeconds > 0 ? `&start=${activeChapterSeconds}&autoplay=1` : ''}`
      : '';

  return (
    <div className="space-y-6">
      <div className="ops-surface rounded-lg p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-mono text-cyan-400">
              <Video className="w-4 h-4" aria-hidden="true" />
              <span>Walkthrough Video Center</span>
            </div>
            <h2 className="text-xl font-semibold text-slate-100">Watch AgentVault in Action</h2>
            <p className="text-sm text-slate-400">
              See how autonomous AI security investigation and deterministic enforcement work together.
            </p>
          </div>

          <button
            type="button"
            onClick={() => setShowConfig((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-cyan-500/50 whitespace-nowrap shrink-0"
          >
            <Film className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
            <span>{showConfig ? 'Hide Video Source Config' : 'Configure Video URL'}</span>
          </button>
        </div>

        {showConfig && (
          <div className="p-4 rounded-lg bg-[#070B14] border border-slate-800 space-y-3">
            <div className="text-xs text-slate-300">
              Set <code className="text-cyan-300">VITE_WALKTHROUGH_VIDEO_URL</code> in your build environment for permanent deployment, or paste a YouTube / direct <code className="text-cyan-300">.mp4</code> URL below to preview immediately.
            </div>
            <div className="flex flex-col sm:flex-row gap-2">
              <input
                type="url"
                aria-label="Walkthrough video URL (MP4 or YouTube)"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://www.youtube.com/watch?v=... or https://.../walkthrough.mp4"
                className="flex-1 px-3 py-2 text-xs font-mono border border-slate-700 rounded-md bg-[#0A101F] text-slate-100"
              />
              <button
                type="button"
                onClick={handleApplyUrl}
                className="px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 whitespace-nowrap"
              >
                Load Video
              </button>
              {overrideUrl && (
                <button
                  type="button"
                  onClick={handleClearOverride}
                  className="inline-flex items-center gap-1 px-3 py-2 text-xs font-medium text-slate-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 whitespace-nowrap"
                >
                  <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Reset</span>
                </button>
              )}
            </div>
            {urlError && <p className="text-xs text-rose-300">{urlError}</p>}
          </div>
        )}

        {/* Responsive Player Area */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-8 space-y-3">
            <div
              ref={playerContainerRef}
              className="relative aspect-video w-full rounded-lg overflow-hidden bg-[#050811] border border-slate-800 flex items-center justify-center"
            >
              {parsed.kind === 'youtube' && (
                <iframe
                  title="AgentVault Walkthrough Video"
                  src={youtubeSrc}
                  className="w-full h-full border-0"
                  allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; fullscreen"
                  allowFullScreen
                />
              )}

              {parsed.kind === 'mp4' && (
                <video
                  ref={videoElRef}
                  src={parsed.srcUrl}
                  controls
                  playsInline
                  onPlay={() => setIsPlaying(true)}
                  onPause={() => setIsPlaying(false)}
                  className="w-full h-full object-contain bg-black"
                />
              )}

              {(parsed.kind === 'none' || parsed.kind === 'invalid') && (
                <div className="p-8 text-center max-w-md space-y-3">
                  <div className="w-12 h-12 rounded-full bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 flex items-center justify-center mx-auto">
                    <Play className="w-5 h-5" aria-hidden="true" />
                  </div>
                  <h3 className="text-base font-semibold text-slate-100">
                    Product walkthrough video coming soon.
                  </h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Once your walkthrough recording is uploaded (MP4 or YouTube), configure{' '}
                    <code className="text-cyan-300">VITE_WALKTHROUGH_VIDEO_URL</code> or click{' '}
                    <span className="text-slate-200 font-medium">Configure Video URL</span> above to play it here with synced chapters.
                  </p>
                </div>
              )}
            </div>

            {/* Dedicated Player Controls Bar */}
            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 rounded-md bg-[#070B14] border border-slate-800 text-xs">
              <div className="flex items-center gap-2">
                {parsed.kind === 'mp4' ? (
                  <button
                    type="button"
                    onClick={() => void handleTogglePlayPause()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 font-medium text-slate-100 bg-[#0D1424] border border-slate-700 rounded hover:border-cyan-500/50"
                  >
                    {isPlaying ? <Pause className="w-3.5 h-3.5" aria-hidden="true" /> : <Play className="w-3.5 h-3.5" aria-hidden="true" />}
                    <span>{isPlaying ? 'Pause' : 'Play'}</span>
                  </button>
                ) : (
                  <span className="font-mono text-slate-400">
                    {parsed.kind === 'youtube' ? 'YouTube Embed Ready' : 'Waiting for VITE_WALKTHROUGH_VIDEO_URL'}
                  </span>
                )}
              </div>

              <button
                type="button"
                onClick={() => void handleFullscreen()}
                disabled={parsed.kind === 'none' || parsed.kind === 'invalid'}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded hover:border-cyan-500/50 disabled:opacity-40"
              >
                <Maximize2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Fullscreen</span>
              </button>
            </div>
          </div>

          {/* 9 Proposed Chapter Timestamps */}
          <div className="lg:col-span-4 rounded-lg bg-[#070B14] border border-slate-800 overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                <Clock className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
                <span>Proposed Chapters (00:00 – 05:20)</span>
              </div>
              <span className="text-[10px] font-mono text-slate-400">Guide</span>
            </div>
            <div className="divide-y divide-slate-800/80 max-h-[380px] overflow-y-auto">
              {VIDEO_CHAPTERS.map((ch) => {
                const isSelected = activeChapterSeconds === ch.seconds && (parsed.kind === 'mp4' || parsed.kind === 'youtube');
                return (
                  <button
                    key={ch.timestamp}
                    type="button"
                    onClick={() => handleJumpChapter(ch.seconds)}
                    className={`w-full text-left px-4 py-2.5 hover:bg-slate-800/40 transition-colors space-y-0.5 ${
                      isSelected ? 'bg-blue-600/10 border-l-2 border-cyan-400' : ''
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-medium text-slate-100">{ch.title}</span>
                      <span className="font-mono text-[11px] text-cyan-400 tabular-nums shrink-0">
                        {ch.timestamp}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 leading-snug">{ch.description}</p>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>

      {/* Recording Storyboard & Narration Script */}
      <div className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-slate-100">
              Video Narration &amp; Recording Storyboard
            </h3>
            <p className="text-xs text-slate-400">
              Complete 9-scene script and expected system outputs for recording the official AgentVault walkthrough video.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleCopyScript()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-cyan-200 bg-cyan-950/50 border border-cyan-500/40 rounded-md hover:bg-cyan-900/50"
            >
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{copiedScript ? 'Copied Script' : 'Copy Narration Script'}</span>
            </button>
            <button
              type="button"
              onClick={() => setShowStoryboard((s) => !s)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500"
            >
              {showStoryboard ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
              <span>{showStoryboard ? 'Collapse' : 'Expand'}</span>
            </button>
          </div>
        </div>

        {showStoryboard && (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Scene / Time</th>
                  <th className="py-2.5 px-4 font-medium">Feature Demonstrated</th>
                  <th className="py-2.5 px-4 font-medium">Screen Action</th>
                  <th className="py-2.5 px-4 font-medium">Narration Script</th>
                  <th className="py-2.5 px-4 font-medium">Expected System Output</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {VIDEO_STORYBOARD.map((row) => (
                  <tr key={row.scene} className="hover:bg-slate-800/25 align-top">
                    <td className="py-3 px-4 font-mono text-cyan-300 whitespace-nowrap tabular-nums">
                      #{row.scene} · {row.timestamp}
                    </td>
                    <td className="py-3 px-4 font-medium text-slate-100 min-w-[160px]">
                      {row.featureDemonstrated}
                    </td>
                    <td className="py-3 px-4 text-slate-300 min-w-[200px]">{row.screenAction}</td>
                    <td className="py-3 px-4 text-slate-200 italic min-w-[240px]">
                      &ldquo;{row.narration}&rdquo;
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-emerald-300 min-w-[180px]">
                      {row.expectedOutput}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
