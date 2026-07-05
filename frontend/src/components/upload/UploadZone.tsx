import { useRef, useState } from "react";
import { Upload } from "lucide-react";

type UploadZoneProps = {
    onFileSelected(file: File): void;
    disabled?: boolean;
};

export default function UploadZone({
    onFileSelected,
    disabled = false,
}: UploadZoneProps) {
    const inputRef = useRef<HTMLInputElement>(null);
    const [dragging, setDragging] = useState(false);

    function openExplorer() {
        if (!disabled) {
            inputRef.current?.click();
        }
    }

    function handleFile(file: File | undefined) {
        if (file && !disabled) {
            onFileSelected(file);
        }
    }

    return (
        <>
            <input
                ref={inputRef}
                hidden
                type="file"
                accept=".pcap,.pcapng"
                onChange={(event) => {
                    handleFile(event.target.files?.[0]);

                    /*
                     * Resetting allows the same file to be
                     * selected again after an analysis.
                     */
                    event.currentTarget.value = "";
                }}
            />

            <div
                role="button"
                tabIndex={disabled ? -1 : 0}
                aria-disabled={disabled}
                className={[
                    "upload-zone",
                    dragging
                        ? "upload-zone--dragging"
                        : "",
                    disabled
                        ? "upload-zone--disabled"
                        : "",
                ]
                    .filter(Boolean)
                    .join(" ")}
                onClick={openExplorer}
                onKeyDown={(event) => {
                    if (
                        event.key === "Enter" ||
                        event.key === " "
                    ) {
                        event.preventDefault();
                        openExplorer();
                    }
                }}
                onDragOver={(event) => {
                    event.preventDefault();

                    if (!disabled) {
                        setDragging(true);
                    }
                }}
                onDragLeave={(event) => {
                    const nextTarget =
                        event.relatedTarget as Node | null;

                    if (
                        !event.currentTarget.contains(
                            nextTarget
                        )
                    ) {
                        setDragging(false);
                    }
                }}
                onDrop={(event) => {
                    event.preventDefault();
                    setDragging(false);

                    handleFile(
                        event.dataTransfer.files[0]
                    );
                }}
            >
                <Upload
                    className="upload-zone__icon"
                    size={40}
                    strokeWidth={2.15}
                />

                <p className="upload-zone__title">
                    Drop a PCAP here
                </p>

                <p className="upload-zone__subtitle">
                    or click to browse
                </p>

                <button
                    type="button"
                    disabled={disabled}
                    className="upload-zone__button"
                    onClick={(event) => {
                        event.stopPropagation();
                        openExplorer();
                    }}
                >
                    Choose capture
                </button>
            </div>
        </>
    );
}