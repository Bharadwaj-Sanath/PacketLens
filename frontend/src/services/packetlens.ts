import axios from "axios";

import api from "./api";
import type {
    Conversation,
    Device,
    PacketRecord,
    ReconstructedEvent,
    ReconstructionSummary,
    StoryEvent,
    TimelineEvent,
    UploadResponse,
} from "../types/analysis";

export async function uploadPCAP(file: File): Promise<UploadResponse> {
    const formData = new FormData();

    formData.append("file", file);

    const response = await api.post<UploadResponse>("/upload", formData, {
        headers: {
            "Content-Type": "multipart/form-data",
        },
    });

    return response.data;
}

export function getApiErrorMessage(error: unknown): string {
    if (axios.isAxiosError(error)) {
        const detail = error.response?.data?.detail;

        if (typeof detail === "string" && detail.trim()) {
            return detail;
        }

        if (error.code === "ECONNABORTED") {
            return "Analysis timed out before the API returned a result.";
        }

        if (!error.response) {
            return "PacketLens could not reach the analysis API.";
        }
    }

    if (error instanceof Error && error.message.trim()) {
        return error.message;
    }

    return "The capture could not be analyzed.";
}

export function isCaptureUnavailableError(error: unknown): boolean {
    return (
        axios.isAxiosError(error) &&
        error.response?.status === 404
    );
}

export async function getDevices(captureId: string): Promise<Device[]> {
    const response = await api.get<Device[]>(
        `/captures/${encodeURIComponent(captureId)}/devices`
    );

    return response.data;
}

export async function getConversations(
    captureId: string
): Promise<Conversation[]> {
    const response = await api.get<Conversation[]>(
        `/captures/${encodeURIComponent(captureId)}/conversations`
    );

    return response.data;
}

export async function getStory(captureId: string): Promise<StoryEvent[]> {
    const response = await api.get<StoryEvent[]>(
        `/captures/${encodeURIComponent(captureId)}/story`
    );

    return response.data;
}

export async function getTimeline(
    captureId: string
): Promise<TimelineEvent[]> {
    const response = await api.get<TimelineEvent[]>(
        `/captures/${encodeURIComponent(captureId)}/timeline`
    );

    return response.data;
}


export async function getReconstructionSummary(
    captureId: string
): Promise<ReconstructionSummary> {
    const response = await api.get<ReconstructionSummary>(
        `/captures/${encodeURIComponent(captureId)}/reconstruction`
    );

    return response.data;
}

export async function getReconstructedEvents(
    captureId: string
): Promise<ReconstructedEvent[]> {
    const response = await api.get<ReconstructedEvent[]>(
        `/captures/${encodeURIComponent(captureId)}/events`
    );

    return response.data;
}

export async function getReconstructedEvent(
    captureId: string,
    eventId: string
): Promise<ReconstructedEvent> {
    const response = await api.get<ReconstructedEvent>(
        `/captures/${encodeURIComponent(captureId)}/events/${encodeURIComponent(eventId)}`
    );

    return response.data;
}

export async function getPacketRecord(
    captureId: string,
    packetNumber: number
): Promise<PacketRecord> {
    const response = await api.get<PacketRecord>(
        `/captures/${encodeURIComponent(captureId)}/packets/${packetNumber}`
    );

    return response.data;
}
