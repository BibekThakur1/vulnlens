"""JSON report generator"""

import json
from pathlib import Path
from typing import Dict

from vulnlens.utils.logger import setup_logger

logger = setup_logger(__name__)


class JSONReporter:
    """Generates JSON security reports"""
    
    def generate(self, results: Dict, output_path: Path):
        """Generate JSON report"""
        
        logger.info(f"Generating JSON report: {output_path}")
        
        # Ensure output directory exists
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Write JSON report
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        
        logger.info(f"Report saved to {output_path}")