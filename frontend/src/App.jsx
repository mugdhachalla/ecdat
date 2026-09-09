import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { DashboardPage } from "./pages/DashboardPage";
import { FindingsListPage } from "./pages/FindingsListPage";
import { FindingDetailPage } from "./pages/FindingDetailPage";
import { PlaceholderPage } from "./pages/PlaceholderPage";
import { NotFoundPage } from "./pages/NotFoundPage";

const PLACEHOLDER_ROUTES = [
  { path: "/runtime", title: "Runtime", description: "Live TLS observation snapshots and static-vs-runtime comparison." },
  { path: "/drift", title: "Drift", description: "Configuration and certificate drift detected between snapshots over time." },
  { path: "/pqc", title: "PQC Migration", description: "Fleet-wide post-quantum migration planning view." },
  { path: "/migration", title: "Migration Guidance", description: "Actionable migration guidance across every finding." },
  { path: "/graph", title: "Knowledge Graph", description: "Relationships between assets, algorithms, and endpoints." },
  { path: "/cbom", title: "CBOM", description: "Cryptographic Bill of Materials export." },
  { path: "/settings", title: "Settings", description: "Scan defaults, risk context, and PQC policy configuration." },
];

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Navigate to="/dashboard" replace />} />
        <Route path="/dashboard" element={<DashboardPage />} />
        <Route path="/findings" element={<FindingsListPage />} />
        <Route path="/findings/:findingId" element={<FindingDetailPage />} />
        {PLACEHOLDER_ROUTES.map((route) => (
          <Route key={route.path} path={route.path} element={<PlaceholderPage title={route.title} description={route.description} />} />
        ))}
        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </BrowserRouter>
  );
}
