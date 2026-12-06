import { useState } from 'react';
import { exportApi } from '@/lib/api/export';

export function useExport() {
  const [isExporting, setIsExporting] = useState(false);

  const exportData = async (
    entityType: string,
    format: string,
    filters?: any,
    fields?: string[]
  ) => {
    setIsExporting(true);
    try {
      const result = await exportApi.customExport({
        entity_type: entityType,
        format,
        filters: filters || {},
        fields,
      });

      // Download file
      if (result.download_url) {
        window.open(result.download_url, '_blank');
      }

      return result;
    } finally {
      setIsExporting(false);
    }
  };

  return {
    exportData,
    isExporting,
  };
}

