import { useQuery } from "@tanstack/react-query";

import { useAnalysis } from "./useAnalysis";
import {
    getConversations,
    getDevices,
    getStory,
    getTimeline,
} from "../services/packetlens";

export function useCaptureData() {
    const { data } = useAnalysis();
    const enabled = Boolean(data);

    const devices = useQuery({
        queryKey: ["capture", data?.filename, "devices"],
        queryFn: getDevices,
        enabled,
        initialData: data?.devices,
    });

    const conversations = useQuery({
        queryKey: ["capture", data?.filename, "conversations"],
        queryFn: getConversations,
        enabled,
        initialData: data?.conversations,
    });

    const story = useQuery({
        queryKey: ["capture", data?.filename, "story"],
        queryFn: getStory,
        enabled,
        initialData: data?.story,
    });

    const timeline = useQuery({
        queryKey: ["capture", data?.filename, "timeline"],
        queryFn: getTimeline,
        enabled,
        initialData: data?.timeline,
    });

    return {
        analysis: data,
        devices,
        conversations,
        story,
        timeline,
    };
}
