"""One term, one monotonic heartbeat deadline. Caller authenticates pulses."""
from time import monotonic
from math import isfinite
from .witness import require,term_number


class HeartbeatWindow:
    def __init__(self,term,seconds,*,clock=monotonic):
        require(term_number(term),'term')
        require(type(seconds) in (float,int) and 0<seconds<=86400,'interval')
        self.term,self.seconds,self.clock = term,seconds,clock
        self.counter = 0
        self.until = self._now()+seconds

    def _now(self):
        now = self.clock()
        require(isfinite(now) and now>=getattr(self,'last',now),'clock')
        self.last = now
        return now

    def remaining(self):
        return max(0,self.until-self._now())

    def pulse(self,term,counter):
        now = self._now()
        if (now>=self.until or not term_number(term) or term!=self.term or
                not term_number(counter) or counter<=self.counter):
            return False
        self.counter = counter
        self.until = now+self.seconds
        return True

    def arm(self,stream):
        left = self.remaining()
        if left<=0:
            raise TimeoutError('heartbeat')
        stream.settimeout(left)
