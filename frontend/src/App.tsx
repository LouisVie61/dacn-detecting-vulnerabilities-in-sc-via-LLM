import { useState } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { type Draft, EMPTY_DRAFT } from "./components/InputPane";
import { Rail } from "./components/Rail";
import { HistoryPage } from "./pages/HistoryPage";
import { ScanPage } from "./pages/ScanPage";

export function App() {
  // Keep the code being edited when the user goes to History and comes back.
  const [draft, setDraft] = useState<Draft>(EMPTY_DRAFT);
  const scanPage = <ScanPage draft={draft} setDraft={setDraft} />;
  return (
    <BrowserRouter>
      <div className="flex min-h-screen">
        <Rail />
        <Routes>
          <Route path="/" element={scanPage} />
          <Route path="/scan/:scanId" element={scanPage} />
          <Route path="/history" element={<HistoryPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </div>
    </BrowserRouter>
  );
}
