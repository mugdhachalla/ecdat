import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";

export function AppShell({ title, children }) {
  return (
    <div className="flex h-screen w-full overflow-hidden bg-base-950">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar pageTitle={title} />
        <main className="flex-1 overflow-y-auto scrollbar-thin px-8 py-7">
          <div className="mx-auto max-w-7xl">{children}</div>
        </main>
      </div>
    </div>
  );
}
