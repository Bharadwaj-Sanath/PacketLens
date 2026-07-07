import {
    useCallback,
    useEffect,
    useMemo,
    useRef,
    useState,
} from "react";

export const PLAYBACK_SPEEDS = [0.5, 1, 2, 5, 10] as const;

export type PlaybackSpeed = (typeof PLAYBACK_SPEEDS)[number];

export type CapturePlaybackOptions = {
    stepTimestamps?: number[];
    minimumVisualDurationSeconds?: number;
};

export type PlaybackState = {
    captureStart: number;
    captureEnd: number;
    duration: number;
    visualDuration: number;
    currentOffset: number;
    currentVisualOffset: number;
    currentTimestamp: number;
    progressPercent: number;
    reachedEventCount: number;
    totalEventCount: number;
    isPlaying: boolean;
    isTimeExpanded: boolean;
    speed: PlaybackSpeed;
    canStepBackward: boolean;
    canStepForward: boolean;
    hasPlaybackRange: boolean;
    play(): void;
    pause(): void;
    togglePlayback(): void;
    restart(): void;
    seek(offsetSeconds: number): void;
    seekVisual(offsetSeconds: number): void;
    stepBackward(): void;
    stepForward(): void;
    setSpeed(speed: PlaybackSpeed): void;
};

const EPSILON_SECONDS = 0.000_001;
const DEFAULT_MINIMUM_VISUAL_DURATION_SECONDS = 4;
const MAX_RENDER_FPS = 30;

function clamp(value: number, minimum: number, maximum: number): number {
    return Math.min(Math.max(value, minimum), maximum);
}

function upperBound(values: number[], target: number): number {
    let low = 0;
    let high = values.length;

    while (low < high) {
        const middle = Math.floor((low + high) / 2);

        if (values[middle] <= target) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }

    return low;
}

function normalizeTimestamps(values: number[]): number[] {
    return values.filter(Number.isFinite).slice().sort((left, right) => left - right);
}

function uniqueOffsets(values: number[]): number[] {
    const result: number[] = [];

    for (const value of values) {
        const previous = result[result.length - 1];

        if (previous === undefined || Math.abs(value - previous) > EPSILON_SECONDS) {
            result.push(value);
        }
    }

    return result;
}

function previousDistinctOffset(values: number[], current: number): number {
    const insertionPoint = upperBound(values, current - EPSILON_SECONDS);
    return insertionPoint > 0 ? values[insertionPoint - 1] : 0;
}

function nextDistinctOffset(
    values: number[],
    current: number,
    duration: number
): number {
    const insertionPoint = upperBound(values, current + EPSILON_SECONDS);
    return insertionPoint < values.length ? values[insertionPoint] : duration;
}

export function useCapturePlayback(
    timestamps: number[],
    options: CapturePlaybackOptions = {}
): PlaybackState {
    const normalizedTimestamps = useMemo(
        () => normalizeTimestamps(timestamps),
        [timestamps]
    );

    const captureStart = normalizedTimestamps[0] ?? 0;
    const captureEnd =
        normalizedTimestamps[normalizedTimestamps.length - 1] ?? captureStart;
    const duration = Math.max(captureEnd - captureStart, 0);

    const offsets = useMemo(
        () => normalizedTimestamps.map((timestamp) => timestamp - captureStart),
        [captureStart, normalizedTimestamps]
    );

    const stepOffsets = useMemo(() => {
        const source =
            options.stepTimestamps && options.stepTimestamps.length > 0
                ? normalizeTimestamps(options.stepTimestamps)
                : normalizedTimestamps;

        return uniqueOffsets(
            source
                .map((timestamp) => timestamp - captureStart)
                .filter(
                    (offset) =>
                        offset >= -EPSILON_SECONDS &&
                        offset <= duration + EPSILON_SECONDS
                )
                .map((offset) => clamp(offset, 0, duration))
        );
    }, [captureStart, duration, normalizedTimestamps, options.stepTimestamps]);

    const minimumVisualDuration = Math.max(
        options.minimumVisualDurationSeconds ??
            DEFAULT_MINIMUM_VISUAL_DURATION_SECONDS,
        0
    );
    const visualDuration =
        duration > 0 ? Math.max(duration, minimumVisualDuration) : 0;
    const isTimeExpanded = duration > 0 && visualDuration > duration;
    const playbackRate = visualDuration > 0 ? duration / visualDuration : 0;

    const [currentOffset, setCurrentOffsetState] = useState(0);
    const [isPlaying, setIsPlaying] = useState(false);
    const [speed, setSpeed] = useState<PlaybackSpeed>(1);

    const currentOffsetRef = useRef(0);
    const animationFrameRef = useRef<number | null>(null);
    const previousFrameTimeRef = useRef<number | null>(null);
    const lastRenderTimeRef = useRef<number | null>(null);

    const setCurrentOffset = useCallback(
        (nextOffset: number, commit = true) => {
            const boundedOffset = clamp(nextOffset, 0, duration);
            currentOffsetRef.current = boundedOffset;

            if (commit) {
                setCurrentOffsetState(boundedOffset);
            }
        },
        [duration]
    );

    const stopAnimation = useCallback(() => {
        if (animationFrameRef.current !== null) {
            window.cancelAnimationFrame(animationFrameRef.current);
            animationFrameRef.current = null;
        }

        previousFrameTimeRef.current = null;
        lastRenderTimeRef.current = null;
    }, []);

    const pause = useCallback(() => {
        setIsPlaying(false);
        setCurrentOffsetState(currentOffsetRef.current);
        stopAnimation();
    }, [stopAnimation]);

    const play = useCallback(() => {
        if (duration <= 0 || normalizedTimestamps.length === 0) {
            return;
        }

        if (currentOffsetRef.current >= duration - EPSILON_SECONDS) {
            setCurrentOffset(0);
        }

        setIsPlaying(true);
    }, [duration, normalizedTimestamps.length, setCurrentOffset]);

    const togglePlayback = useCallback(() => {
        if (isPlaying) {
            pause();
        } else {
            play();
        }
    }, [isPlaying, pause, play]);

    const restart = useCallback(() => {
        pause();
        setCurrentOffset(0);
    }, [pause, setCurrentOffset]);

    const seek = useCallback(
        (offsetSeconds: number) => {
            setCurrentOffset(offsetSeconds);

            if (offsetSeconds >= duration - EPSILON_SECONDS) {
                pause();
            }
        },
        [duration, pause, setCurrentOffset]
    );

    const seekVisual = useCallback(
        (visualOffsetSeconds: number) => {
            if (visualDuration <= 0 || duration <= 0) {
                return;
            }

            const boundedVisualOffset = clamp(
                visualOffsetSeconds,
                0,
                visualDuration
            );
            seek((boundedVisualOffset / visualDuration) * duration);
        },
        [duration, seek, visualDuration]
    );

    const stepBackward = useCallback(() => {
        pause();
        setCurrentOffset(
            previousDistinctOffset(stepOffsets, currentOffsetRef.current)
        );
    }, [pause, setCurrentOffset, stepOffsets]);

    const stepForward = useCallback(() => {
        pause();
        setCurrentOffset(
            nextDistinctOffset(stepOffsets, currentOffsetRef.current, duration)
        );
    }, [duration, pause, setCurrentOffset, stepOffsets]);

    useEffect(() => {
        if (!isPlaying) {
            return;
        }

        const advance = (frameTime: number) => {
            if (previousFrameTimeRef.current === null) {
                previousFrameTimeRef.current = frameTime;
                lastRenderTimeRef.current = frameTime;
                animationFrameRef.current = window.requestAnimationFrame(advance);
                return;
            }

            const elapsedSeconds =
                (frameTime - previousFrameTimeRef.current) / 1000;
            previousFrameTimeRef.current = frameTime;

            const nextOffset =
                currentOffsetRef.current +
                elapsedSeconds * speed * playbackRate;

            if (nextOffset >= duration) {
                setCurrentOffset(duration);
                setIsPlaying(false);
                stopAnimation();
                return;
            }

            const minimumRenderInterval = 1000 / MAX_RENDER_FPS;
            const shouldCommit =
                lastRenderTimeRef.current === null ||
                frameTime - lastRenderTimeRef.current >= minimumRenderInterval;

            setCurrentOffset(nextOffset, shouldCommit);

            if (shouldCommit) {
                lastRenderTimeRef.current = frameTime;
            }

            animationFrameRef.current = window.requestAnimationFrame(advance);
        };

        animationFrameRef.current = window.requestAnimationFrame(advance);

        return stopAnimation;
    }, [
        duration,
        isPlaying,
        playbackRate,
        setCurrentOffset,
        speed,
        stopAnimation,
    ]);

    useEffect(() => stopAnimation, [stopAnimation]);

    const reachedEventCount = upperBound(
        offsets,
        currentOffset + EPSILON_SECONDS
    );
    const currentVisualOffset =
        duration > 0 && visualDuration > 0
            ? (currentOffset / duration) * visualDuration
            : 0;

    return {
        captureStart,
        captureEnd,
        duration,
        visualDuration,
        currentOffset,
        currentVisualOffset,
        currentTimestamp: captureStart + currentOffset,
        progressPercent:
            duration > 0 ? (currentOffset / duration) * 100 : 0,
        reachedEventCount,
        totalEventCount: offsets.length,
        isPlaying,
        isTimeExpanded,
        speed,
        canStepBackward: currentOffset > EPSILON_SECONDS,
        canStepForward:
            duration > 0 && currentOffset < duration - EPSILON_SECONDS,
        hasPlaybackRange: duration > 0 && offsets.length > 0,
        play,
        pause,
        togglePlayback,
        restart,
        seek,
        seekVisual,
        stepBackward,
        stepForward,
        setSpeed,
    };
}
