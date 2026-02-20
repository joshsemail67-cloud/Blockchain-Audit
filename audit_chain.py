import hashlib 
import json
import time

class Block:
    "Represents a single audit log entry (a Block)"
    def __init__(self, index, event_data, previous_hash):
        self.index = index
        self.timestamp = time.ctime()
        self.event_data = event_data
        self.previous_hash = previous_hash
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        "Creates a digital fingerprint of the block"
        block_string = json.dumps({
            "index": self.index,
            "timestamp": self.timestamp,
            "event_data": self.event_data,
            "previous_hash": self.previous_hash
        }, sort_keys=True).encode()

        return hashlib.sha256(block_string).hexdigest()
class AuditLogChain:
        "Manages the sequence of blocks and ensures integrity"
        def __init__(self):
             self.chain = [self.create_genesis_block()]

        def create_genesis_block(self):
             return Block(0, "Genesis Audit Log Initialized", "0")
        
        def add_audit_entry(self, user, action, system_id):
            event = {
                  "user": user,
                  "action": action,
                  "system_id": system_id
            }
            prev_block = self.chain[-1]
            new_block = Block(len(self.chain), event, prev_block.hash)
            self.chain.append(new_block)
        
        def is_chain_valid(self):
             
               for i in range(1, len(self.chain)):
                  current = self.chain[i]
                  previous = self.chain[i-1]

                  # Check 1: Does the data match the hash?
                  if current.hash != current.calculate_hash():
                       print(f"ALERT: Data tampering detected at Block {i}!")
                       return False
                  # Check 2: Is the chain link broken?
                  if current.previous_hash != previous.hash:
                       print(f"ALERT: Chain link broken between Block {i-1} and {i}!")
                       return False
               return True
               
        def export_to_json(self, filename="audit_log.json"):
                  "Saves the blockchain to a file for Power BI analysis"
                  chain_data = []
                  for block in self.chain:
                       # convert block object to a dictionary for JSON
                       chain_data.append(block.__dict__)

                  with open(filename, "w") as f:
                       json.dump(chain_data, f, indent=4)
                       print(f"\n[SYSTEM] Audit log exported to {filename}")

# main execution
if __name__ == "__main__":
     # 1. Start the Audit System
     my_log = AuditLogChain()

     # 2. Log some IT Security Events
     print("Recording IT events...")
     my_log.add_audit_entry("joshu", "Login Success", "SRV-001")
     my_log.add_audit_entry("admin", "Firewall Rule Update", "FW-01")
     my_log.add_audit_entry("joshu", "Access Denied - Restricted Folder", "DB-FINANCE")

     # 3. Verify the Integrity
     print(f"Is the Audit Log Secure? {my_log.is_chain_valid()}")

     # 4. Export for Power BI
     my_log.export_to_json()

           

            
        

        
        
        
        



        