import { ChevronRight } from "lucide-react";

import type { ReconstructedEvent } from "../../types/analysis";
import {
    formatCount,
    formatTimestamp,
} from "../../utils/format";
import {
    formatReconstructedRoute,
    getEventCategoryLabel,
    getEventStatusLabel,
    getReconstructionTone,
} from "../../utils/reconstructionPresentation";

import "./Reconstruction.css";

export default function ReconstructedEventCard({
    event,
    selected = false,
    onSelect,
    compact = false,
}: {
    event: ReconstructedEvent;
    selected?: boolean;
    onSelect(event: ReconstructedEvent): void;
    compact?: boolean;
}) {
    const tone = getReconstructionTone(event);

    return (
        <button
            type="button"
            onClick={() => onSelect(event)}
            aria-pressed={selected}
            className={`reconstruction-event-card reconstruction-event-card--${tone} ${
                selected ? "reconstruction-event-card--selected" : ""
            } ${compact ? "reconstruction-event-card--compact" : ""}`}
        >
            <span className="reconstruction-event-card__marker" />

            <span className="reconstruction-event-card__body">
                <span className="reconstruction-event-card__meta">
                    <time>{formatTimestamp(event.start_time)}</time>
                    <span>{getEventCategoryLabel(event)}</span>
                    <span>{getEventStatusLabel(event)}</span>
                </span>

                <strong>{event.title}</strong>

                <span className="reconstruction-event-card__summary">
                    {event.summary}
                </span>

                <span className="reconstruction-event-card__footer">
                    <span>{formatReconstructedRoute(event)}</span>
                    <span>
                        {formatCount(event.evidence.packet_count, "packet")} linked
                    </span>
                </span>
            </span>

            <ChevronRight
                aria-hidden="true"
                size={17}
                strokeWidth={1.8}
                className="reconstruction-event-card__chevron"
            />
        </button>
    );
}
