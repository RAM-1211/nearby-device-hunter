import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from src.database import execute_query, execute_one


class ServiceModel:
    """Real nmap -sV service/version banners. No CVE lookup, no exploit
    metadata - this stores what nmap observed, nothing it infers."""

    @staticmethod
    def bulk_insert(device_id, session_id, service_rows):
        execute_query("DELETE FROM services WHERE device_id=%s", (device_id,), fetch=False)
        for r in service_rows:
            execute_query(
                """INSERT INTO services
                     (device_id, session_id, port, proto, state, service_name, product, version)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                (device_id, session_id, r['port'], r.get('proto', 'tcp'), r.get('state'),
                 r.get('service_name'), r.get('product'), r.get('version')),
                fetch=False
            )

    @staticmethod
    def get_by_device(device_id):
        return execute_query(
            "SELECT * FROM services WHERE device_id=%s ORDER BY port ASC", (device_id,)
        )
