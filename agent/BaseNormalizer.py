from abc import ABC, abstractmethod
from typing import Any

class BaseEvent(ABC):
    @abstractmethod
    def normalize_log(self, raw: dict | str) -> dict:
        #event = self.base_event(raw, "nginx", "web_access")
        pass
        
    ## 공통 스키마 필드
    def base_event(self) -> dict[str, Any]: #dict[str, str | None | dict[str, str | None]]:
        field = {
            "@timestamp": None,
            
            "event": {
            "module": None,
            "dataset": None,
            "kind": None,
            "action": None,
            "outcome": None,
            #"original": None,
            },
            
            "source": {
                "src_ip" : None,
                "src_port" : None
                },
            "destination": {
                "dst_ip" : None,
                "dst_port" : None
                },
            "http": {},
            "url": {},
            "transaction": {},
            "message" : []
        }
        return field
    # optional
    #"method": None,
    #"uri": None,
    #"status": None,
    #"user_agent": None,
    #"blocked": None,
    
    #"severity": None,
    #"waf_rule_id": None,
    #"waf_message": None,