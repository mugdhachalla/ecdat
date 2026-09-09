import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { DashboardPage } from "./pages/DashboardPage";
import { InventoryPage } from "./pages/InventoryPage";
import { FindingsListPage } from "./pages/FindingsListPage";
import { FindingDetailPage } from "./pages/FindingDetailPage";
import { RuntimePage } from "./pages/RuntimePage";
import { DriftPage } from "./pages/DriftPage";
import { PQC } from "./pages/PQC";
import { Migration } from "./pages/Migration";
import { PlaceholderPage } from "./pages/PlaceholderPage";
import { NotFoundPage } from "./pages/NotFoundPage";

const PLACEHOLDER_ROUTES = [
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
        <Route path="/inventory" element={<InventoryPage />} />
        <Route path="/findings" element={<FindingsListPage />} />
        <Route path="/findings/:findingId" element={<FindingDetailPage />} />
        <Route path="/runtime" element={<RuntimePage />} />
        <Route path="/drift" element={<DriftPage />} />
        <Route path="/pqc" element={<PQC />} />
        <Route path="/migration" element={<Migration />} />
        {PLACEHOLDER_ROUTES.map((route) => (
          <Route key={route.path} path={route.path} element={<PlaceholderPage title={route.title} description={route.description} />} />
        ))}
        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </BrowserRouter>
  );
}
