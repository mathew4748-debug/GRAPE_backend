from BaseNormalizer import *

#Modsecurity로그 정규화 함수
class modsecurity(BaseEvent):
    def normalize_log(self, raw: dict):
        normalized_events = []
        
        transaction = raw.get("transaction", {})
        request = transaction.get("request", {})
        response = transaction.get("response", {})
        messages = transaction.get("messages", [])
        
        data = self.base_event()    
            
        data["@timestamp"] = transaction.get("time_stamp")
        
        data["event"].update({
            "module": "modsecurity",
            "dataset": "modsec_audit.log",
            "action": (
            "blocked" 
            if transaction.get("is_interrupted") #Modsecurity 차단 여부 필드 
            else "allowed"
            ),
            "outcome": response.get("http_code")
        })
        data["source"].update({
            "src_ip": transaction.get("clinet_ip"),
            "src_port" : transaction.get("client_port")
        })
        data["destination"].update({
            "dst_ip": transaction.get("host_ip"),
            "dst_port": transaction.get("host_port")
        })
        data["http"].update({
            "method": request.get("method"),
            "status": response.get("http_code")
        })
        data["url"].update({
            "uri": request.get("uri")
        })
        #탐지 messages가 있으면 로그 유형 alert, 없으면 event
        if messages:
            data["event"] = "alert"
            data["message"] = messages    
        else:
            data["message"] = messages
            data["event"] = "event"
        normalized_events.append(data)        
                     
        return normalized_events