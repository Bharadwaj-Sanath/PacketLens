export default function Header() {
    return (
        <header className="app-header">
            <p className="app-header__title">
                Capture intelligence
            </p>

            <div className="app-header__status">
                <span className="app-header__status-dot" />
                <span>Local analysis</span>
            </div>
        </header>
    );
}