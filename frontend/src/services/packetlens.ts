import api from "./api";
import type {
    Conversation,
    Device,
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

export async function getDevices(): Promise<Device[]> {
    const response = await api.get<Device[]>("/devices");

    return response.data;
}

export async function getConversations(): Promise<Conversation[]> {
    const response = await api.get<Conversation[]>("/conversations");

    return response.data;
}

export async function getStory(): Promise<StoryEvent[]> {
    const response = await api.get<StoryEvent[]>("/story");

    return response.data;
}

export async function getTimeline(): Promise<TimelineEvent[]> {
    const response = await api.get<TimelineEvent[]>("/timeline");

    return response.data;
}
