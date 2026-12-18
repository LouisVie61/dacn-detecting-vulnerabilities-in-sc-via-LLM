import { useEffect } from "react";

export function useDocumentTitle(page: string | null) {
  useEffect(() => {
    document.title = page ? `${page} - VulnScan` : "VulnScan";
  }, [page]);
}
