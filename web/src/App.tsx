import { useState } from "react";
import { QueryClient } from "@tanstack/react-query";
import { PersistQueryClientProvider } from "@tanstack/react-query-persist-client";
import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import { AppShell } from "./components/AppShell";
import { PreferencesProvider } from "./lib/preferences";
import {
  CACHE_BUSTER,
  PERSIST_MAX_AGE_MS,
  queryPersister,
  shouldPersistQuery,
} from "./lib/queryCache";
import { AccountsPage } from "./pages/AccountsPage";
import { AuditPage } from "./pages/AuditPage";
import { ChatsPage } from "./pages/ChatsPage";
import { LoginPage } from "./pages/LoginPage";
import { OAuthPage } from "./pages/OAuthPage";
import { SafetyPolicyPage } from "./pages/SafetyPolicyPage";
import { ToolsPage } from "./pages/ToolsPage";
import { WorkspaceProvider } from "./state/workspace";

export function createAppQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        // Settings only change through this UI, and every mutation updates or invalidates the
        // cache, so a longer freshness window just avoids redundant reloads between pages.
        staleTime: 5 * 60_000,
        gcTime: 30 * 60_000,
        refetchOnWindowFocus: false,
      },
    },
  });
}

function WorkspaceLayout() {
  return (
    <WorkspaceProvider>
      <AppShell />
    </WorkspaceProvider>
  );
}

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/settings/login" element={<LoginPage />} />
      <Route path="/settings" element={<WorkspaceLayout />}>
        <Route index element={<ToolsPage />} />
        <Route path="tools" element={<ToolsPage />} />
        <Route path="chats" element={<ChatsPage />} />
        <Route path="safety" element={<SafetyPolicyPage />} />
        <Route path="accounts" element={<AccountsPage />} />
        <Route path="oauth" element={<OAuthPage />} />
        <Route path="audit" element={<AuditPage />} />
        <Route path="*" element={<Navigate to="/settings/tools" replace />} />
      </Route>
      <Route path="*" element={<Navigate to="/settings/tools" replace />} />
    </Routes>
  );
}

export function App() {
  const [queryClient] = useState(createAppQueryClient);
  return (
    <PersistQueryClientProvider
      client={queryClient}
      persistOptions={{
        persister: queryPersister,
        maxAge: PERSIST_MAX_AGE_MS,
        buster: CACHE_BUSTER,
        dehydrateOptions: { shouldDehydrateQuery: shouldPersistQuery },
      }}
      // A restored snapshot renders instantly; one background state fetch then confirms the
      // session is still valid (a 401 clears the snapshot and redirects to sign-in).
      onSuccess={() => queryClient.invalidateQueries({ queryKey: ["settings-state"] })}
    >
      <PreferencesProvider>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </PreferencesProvider>
    </PersistQueryClientProvider>
  );
}
