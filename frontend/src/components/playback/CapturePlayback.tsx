import {
    Pause,
    Play,
    RotateCcw,
    SkipBack,
    SkipForward,
} from "lucide-react";

import "./CapturePlayback.css";

import {
    PLAYBACK_SPEEDS,
    type PlaybackSpeed,
    type PlaybackState,
} from "../../hooks/useCapturePlayback";
import {
    formatNumber,
    formatTimestamp,
} from "../../utils/format";

function formatClock(seconds: number): string {
    if (!Number.isFinite(seconds) || seconds <= 0) {
        return "00:00";
    }

    if (seconds < 1) {
        return `${Math.max(Math.round(seconds * 1000), 1)} ms`;
    }

    const roundedSeconds = Math.floor(seconds);
    const hours = Math.floor(roundedSeconds / 3600);
    const minutes = Math.floor((roundedSeconds % 3600) / 60);
    const remainingSeconds = roundedSeconds % 60;

    if (hours > 0) {
        return `${hours}:${String(minutes).padStart(2, "0")}:${String(
            remainingSeconds
        ).padStart(2, "0")}`;
    }

    return `${String(minutes).padStart(2, "0")}:${String(
        remainingSeconds
    ).padStart(2, "0")}`;
}

export default function CapturePlayback({
    playback,
}: {
    playback: PlaybackState;
}) {
    const playbackStatus = playback.isPlaying
        ? `Playing at ${playback.speed}×`
        : playback.currentOffset >= playback.duration && playback.duration > 0
          ? "Playback complete"
          : "Paused";

    const displayOffset = playback.isTimeExpanded
        ? playback.currentVisualOffset
        : playback.currentOffset;
    const displayDuration = playback.isTimeExpanded
        ? playback.visualDuration
        : playback.duration;
    const recordedDurationLabel = formatClock(playback.duration);
    const middleLabel = playback.isTimeExpanded
        ? `Visual timing expanded · recorded span ${recordedDurationLabel}`
        : "Recorded capture · not live";

    return (
        <section
            className="capture-playback"
            aria-label="Recorded capture playback controls"
        >
            <div className="capture-playback__heading">
                <div>
                    <p>CAPTURE PLAYBACK</p>
                    <h2>Replay recorded activity</h2>
                </div>

                <span className="capture-playback__status">
                    <i aria-hidden="true" />
                    {playbackStatus}
                </span>
            </div>

            <div className="capture-playback__body">
                <div className="capture-playback__transport">
                    <button
                        type="button"
                        onClick={playback.restart}
                        disabled={!playback.hasPlaybackRange}
                        aria-label="Restart capture playback"
                        title="Restart capture playback"
                    >
                        <RotateCcw size={17} strokeWidth={1.9} />
                    </button>

                    <button
                        type="button"
                        onClick={playback.stepBackward}
                        disabled={!playback.canStepBackward}
                        aria-label="Step to previous reconstructed event"
                        title="Step to previous reconstructed event"
                    >
                        <SkipBack size={17} strokeWidth={1.9} />
                    </button>

                    <button
                        type="button"
                        onClick={playback.togglePlayback}
                        disabled={!playback.hasPlaybackRange}
                        className="capture-playback__primary-control"
                        aria-label={
                            playback.isPlaying
                                ? "Pause capture playback"
                                : "Play capture playback"
                        }
                        aria-pressed={playback.isPlaying}
                    >
                        {playback.isPlaying ? (
                            <Pause size={18} fill="currentColor" />
                        ) : (
                            <Play size={18} fill="currentColor" />
                        )}
                    </button>

                    <button
                        type="button"
                        onClick={playback.stepForward}
                        disabled={!playback.canStepForward}
                        aria-label="Step to next reconstructed event"
                        title="Step to next reconstructed event"
                    >
                        <SkipForward size={17} strokeWidth={1.9} />
                    </button>
                </div>

                <div className="capture-playback__timeline">
                    <div className="capture-playback__time-row">
                        <strong>
                            {formatClock(displayOffset)}
                            <span> / {formatClock(displayDuration)}</span>
                        </strong>

                        <span title={formatTimestamp(playback.currentTimestamp)}>
                            {formatNumber(playback.reachedEventCount)} of{" "}
                            {formatNumber(playback.totalEventCount)} packet events reached
                            {playback.isTimeExpanded
                                ? ` · ${recordedDurationLabel} recorded`
                                : ""}
                        </span>
                    </div>

                    <input
                        type="range"
                        min={0}
                        max={Math.max(displayDuration, 0.001)}
                        step={Math.max(displayDuration / 10_000, 0.000_001)}
                        value={displayOffset}
                        disabled={!playback.hasPlaybackRange}
                        onChange={(event) => {
                            const nextOffset = Number(event.target.value);

                            if (playback.isTimeExpanded) {
                                playback.seekVisual(nextOffset);
                            } else {
                                playback.seek(nextOffset);
                            }
                        }}
                        aria-label="Capture playback position"
                        aria-valuetext={`${formatClock(
                            displayOffset
                        )} of ${formatClock(displayDuration)}${
                            playback.isTimeExpanded
                                ? ` visual replay; ${recordedDurationLabel} recorded`
                                : ""
                        }`}
                        style={{
                            background: `linear-gradient(to right, #22d3ee 0%, #22d3ee ${playback.progressPercent}%, #252c39 ${playback.progressPercent}%, #252c39 100%)`,
                        }}
                    />

                    <div className="capture-playback__range-labels">
                        <span>Capture start</span>
                        <span>{middleLabel}</span>
                        <span>Capture end</span>
                    </div>
                </div>

                <div
                    className="capture-playback__speeds"
                    aria-label="Playback speed"
                >
                    {PLAYBACK_SPEEDS.map((speed) => (
                        <SpeedButton
                            key={speed}
                            speed={speed}
                            active={playback.speed === speed}
                            onSelect={playback.setSpeed}
                        />
                    ))}
                </div>
            </div>
        </section>
    );
}

function SpeedButton({
    speed,
    active,
    onSelect,
}: {
    speed: PlaybackSpeed;
    active: boolean;
    onSelect(speed: PlaybackSpeed): void;
}) {
    return (
        <button
            type="button"
            onClick={() => onSelect(speed)}
            className={active ? "capture-playback__speed--active" : undefined}
            aria-pressed={active}
            aria-label={`Set playback speed to ${speed} times`}
        >
            {speed}×
        </button>
    );
}
