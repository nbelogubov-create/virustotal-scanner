import logging

def setup_logger():
    logging.basicConfig(
        filename='virustotal.log',
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    return logging.getLogger(__name__)
