"""HTML Report Generator for CloudGuard"""

import os
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any
from jinja2 import Environment, FileSystemLoader

# Try importing WeasyPrint for PDF export if needed later
try:
    from weasyprint import HTML
    HAS_WEASYPRINT = True
except (ImportError, OSError, Exception):
    HAS_WEASYPRINT = False

class ReportGenerator:
    """Generates HTML reports from findings"""
    
    def __init__(self):
        # Setup Jinja2 environment
        template_dir = Path(__file__).parent / 'templates'
        self.env = Environment(loader=FileSystemLoader(str(template_dir)))
        
        # Add getattr to jinja environment so we can dynamically pull fields
        # whether they are Finding or AWSFinding
        self.env.globals['getattr'] = getattr
        
    def generate_html(self, findings: List[Any], summary: Dict[str, int], target: str, output_path: str):
        """Generate an HTML report"""
        
        template = self.env.get_template('report.html')
        
        html_content = template.render(
            findings=findings,
            summary=summary,
            target=target,
            date=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )
        
        # Ensure output directory exists
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
            
        return html_content
        
    def generate_pdf(self, html_content: str, output_path: str):
        """Generate a PDF report from HTML (if weasyprint is installed)"""
        if not HAS_WEASYPRINT:
            print("Warning: WeasyPrint not installed. Cannot generate PDF.")
            return False
            
        try:
            HTML(string=html_content).write_pdf(output_path)
            return True
        except Exception as e:
            print(f"Error generating PDF: {e}")
            return False
