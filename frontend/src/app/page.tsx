import { ServiceInfoPanel } from "./service-info";

export default function HomePage() {
  return (
    <main className="papita-page">
      <h1>Papita Unified Auth</h1>
      <p>Unified SSO broker, network-zone channel governor, and contract-driven authorization hub</p>
      <ServiceInfoPanel />
    </main>
  );
}
