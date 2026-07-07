import { useEffect } from "react";
import {
    useQuery,
    useQueryClient,
} from "@tanstack/react-query";

import { useAnalysis } from "./useAnalysis";
import {
    getConversations,
    getDevices,
    getReconstructedEvents,
    getReconstructionSummary,
    getStory,
    getTimeline,
    isCaptureUnavailableError,
} from "../services/packetlens";

function retryCaptureRequest(
    failureCount: number,
    error: unknown
): boolean {
    return (
        !isCaptureUnavailableError(error) &&
        failureCount < 2
    );
}

export function useCaptureData() {
    const {
        data,
        notice,
        clearUnavailableCapture,
    } = useAnalysis();
    const queryClient = useQueryClient();
    const captureId = data?.capture_id;
    const enabled = Boolean(captureId);

    const devices = useQuery({
        queryKey: ["capture", captureId, "devices"],
        queryFn: () => getDevices(captureId!),
        enabled,
        initialData: data?.devices,
        retry: retryCaptureRequest,
    });

    const conversations = useQuery({
        queryKey: ["capture", captureId, "conversations"],
        queryFn: () => getConversations(captureId!),
        enabled,
        initialData: data?.conversations,
        retry: retryCaptureRequest,
    });

    const reconstruction = useQuery({
        queryKey: ["capture", captureId, "reconstruction"],
        queryFn: () => getReconstructionSummary(captureId!),
        enabled,
        initialData: data?.reconstruction,
        retry: retryCaptureRequest,
    });

    const reconstructedEvents = useQuery({
        queryKey: ["capture", captureId, "events"],
        queryFn: () => getReconstructedEvents(captureId!),
        enabled,
        initialData: data?.events,
        retry: retryCaptureRequest,
    });

    const story = useQuery({
        queryKey: ["capture", captureId, "story"],
        queryFn: () => getStory(captureId!),
        enabled,
        initialData: data?.story,
        retry: retryCaptureRequest,
    });

    const timeline = useQuery({
        queryKey: ["capture", captureId, "timeline"],
        queryFn: () => getTimeline(captureId!),
        enabled,
        initialData: data?.timeline,
        retry: retryCaptureRequest,
    });

    const captureUnavailable = [
        devices,
        conversations,
        reconstruction,
        reconstructedEvents,
        story,
        timeline,
    ].some(
        (query) =>
            query.isError &&
            isCaptureUnavailableError(query.error)
    );

    useEffect(() => {
        if (!captureId || !captureUnavailable) {
            return;
        }

        clearUnavailableCapture(captureId);

        void queryClient
            .cancelQueries({
                queryKey: ["capture", captureId],
            })
            .finally(() => {
                queryClient.removeQueries({
                    queryKey: ["capture", captureId],
                });
            });
    }, [
        captureId,
        captureUnavailable,
        clearUnavailableCapture,
        queryClient,
    ]);

    return {
        analysis: data,
        notice,
        devices,
        conversations,
        reconstruction,
        reconstructedEvents,
        story,
        timeline,
    };
}
