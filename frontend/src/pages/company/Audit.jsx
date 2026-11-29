import AuditLog from "../../components/AuditLog.jsx";
import { PageHead } from "../../components/ui.jsx";

export default function Audit() {
  return (
    <>
      <PageHead title="Audit log" subtitle="Actions taken inside your company" />
      <AuditLog />
    </>
  );
}
