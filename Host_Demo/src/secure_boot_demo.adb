with Ada.Command_Line;
with Ada.Text_IO;

with Secure_Boot;
with Trusted_Crypto;

use Ada.Text_IO;
use Secure_Boot;

procedure Secure_Boot_Demo is

   S : Boot_State;

   Pass_Count : Natural :=
     0;

   Fail_Count : Natural :=
     0;

   Valid_Signature : constant Byte :=
     Byte (16#A5#);


   --------------------------------------------------
   -- SIMPLE TEST CHECK
   --------------------------------------------------

   procedure Check
     (Condition : Boolean;
      Name      : String)
   is
   begin

      if Condition then

         Pass_Count :=
           Pass_Count + 1;

         Put_Line
           ("[PASS] " & Name);

      else

         Fail_Count :=
           Fail_Count + 1;

         Put_Line
           ("[FAIL] " & Name);

      end if;

   end Check;


   --------------------------------------------------
   -- CREATE SYNTHETIC UPDATE PACKAGE
   --------------------------------------------------

   function Make_Package
     (Device          : Device_Id;
      Version         : Firmware_Version;
      Size            : Image_Size;
      Target          : Slot_Id;
      Expected_Digest : Digest_Type;
      Signature_Tag   : Byte;
      Good_Magic      : Boolean)
      return Package_Bytes
   is

      Data : Package_Bytes :=
        (others => 0);

   begin

      --------------------------------------------------
      -- MAGIC "SBUP"
      --------------------------------------------------

      if Good_Magic then

         Data (1) := Byte (16#53#);
         Data (2) := Byte (16#42#);
         Data (3) := Byte (16#55#);
         Data (4) := Byte (16#50#);

      else

         Data (1) := 0;
         Data (2) := 0;
         Data (3) := 0;
         Data (4) := 0;

      end if;


      --------------------------------------------------
      -- DEVICE
      --------------------------------------------------

      if Device = STM32F746 then

         Data (5) :=
           1;

      else

         Data (5) :=
           2;

      end if;


      --------------------------------------------------
      -- VERSION
      --------------------------------------------------

      Data (6) :=
        Byte
          (Natural (Version) / 256);

      Data (7) :=
        Byte
          (Natural (Version) mod 256);


      --------------------------------------------------
      -- IMAGE SIZE
      --------------------------------------------------

      Data (8) :=
        Byte
          (Natural (Size) / 256);

      Data (9) :=
        Byte
          (Natural (Size) mod 256);


      --------------------------------------------------
      -- TARGET SLOT
      --------------------------------------------------

      if Target = Slot_A then

         Data (10) :=
           0;

      else

         Data (10) :=
           1;

      end if;


      --------------------------------------------------
      -- DIGEST
      --------------------------------------------------

      for I in Expected_Digest'Range loop

         Data (10 + I) :=
           Expected_Digest (I);

      end loop;


      --------------------------------------------------
      -- SIGNATURE
      --------------------------------------------------

      Data (43) :=
        Signature_Tag;


      --------------------------------------------------
      -- RESERVED BYTES
      --------------------------------------------------

      Data (44) :=
        0;

      Data (45) :=
        0;


      return Data;

   end Make_Package;


   --------------------------------------------------
   -- PRINT CURRENT BOOT STATE
   --------------------------------------------------

   procedure Print_State
     (Title : String)
   is
   begin

      New_Line;

      Put_Line
        ("========================================");

      Put_Line (Title);

      Put_Line
        ("========================================");

      Put_Line
        ("Active slot: "
         & Slot_Id'Image
             (S.Active));

      Put_Line
        ("Highest confirmed version: "
         & Firmware_Version'Image
             (S.Highest_Confirmed));

      Put_Line
        ("Slot A version: "
         & Firmware_Version'Image
             (S.A.Version));

      Put_Line
        ("Slot A status: "
         & Slot_Status'Image
             (S.A.Status));

      Put_Line
        ("Slot B version: "
         & Firmware_Version'Image
             (S.B.Version));

      Put_Line
        ("Slot B status: "
         & Slot_Status'Image
             (S.B.Status));

      Put_Line
        ("Recovery mode: "
         & Boolean'Image
             (S.Recovery_Mode));

   end Print_State;


   --------------------------------------------------
   -- VERIFY AND STAGE ONE PACKAGE
   --------------------------------------------------

   procedure Verify_And_Stage
     (Label_Text      : String;
      Package_Data    : Package_Bytes;
      Length          : Received_Length;
      Payload_Id      : Natural;
      Expected_Accept : Boolean;
      Expected_Reason : Reject_Reason;
      Accepted        : out Boolean)
   is

      M : constant Manifest :=
        Parse_Manifest
          (Package_Data,
           Length);

      Signature_OK : constant Boolean :=
        Trusted_Crypto.Signature_Valid
          (M.Signature_Tag);

      Actual_Digest : constant Digest_Type :=
        Trusted_Crypto.Compute_Digest
          (Payload_Id);

      Result : Verification_Result;

   begin

      New_Line;

      Put_Line
        ("TEST: " & Label_Text);


      Verify_Update
        (M                 => M,
         Signature_OK      => Signature_OK,
         Actual_Digest     => Actual_Digest,
         Highest_Confirmed => S.Highest_Confirmed,
         Expected_Target   => Inactive_Slot (S),
         Result            => Result);


      if Result.Accepted then

         Put_Line
           ("Decision: ACCEPT");

      else

         Put_Line
           ("Decision: REJECT");

      end if;


      Put_Line
        ("Reason: "
         & Reject_Reason'Image
             (Result.Reason));


      Check
        (Result.Accepted =
           Expected_Accept,
         Label_Text & " decision");


      Check
        (Result.Reason =
           Expected_Reason,
         Label_Text & " reason");


      Accepted :=
        Result.Accepted;


      if Result.Accepted then

         Begin_Install
           (S             => S,
            M             => M,
            Actual_Digest => Actual_Digest);

      end if;

   end Verify_And_Stage;


   --------------------------------------------------
   -- TEST DATA
   --------------------------------------------------

   D1 : constant Digest_Type :=
     Trusted_Crypto.Compute_Digest (1001);

   D2 : constant Digest_Type :=
     Trusted_Crypto.Compute_Digest (2002);

   D3 : constant Digest_Type :=
     Trusted_Crypto.Compute_Digest (3003);

   D4 : constant Digest_Type :=
     Trusted_Crypto.Compute_Digest (4004);

   P : Package_Bytes :=
     (others => 0);

   Accepted : Boolean :=
     False;


begin

   Put_Line
     ("========================================");

   Put_Line
     ("FORMALLY VERIFIED SECURE BOOT");

   Put_Line
     ("SPRINT 5 / FINAL DEMO");

   Put_Line
     ("========================================");


   --------------------------------------------------
   -- INITIAL KNOWN-GOOD FIRMWARE V1
   --------------------------------------------------

   Initialize
     (S,
      Initial_Version => 1,
      Initial_Digest  => D1);


   Check
     (S.Active = Slot_A
      and then S.A.Status = Confirmed,
      "Known-good firmware V1 initialized");


   Print_State
     ("INITIAL STATE");


   --------------------------------------------------
   -- TEST 1: VALID VERSION 2
   --------------------------------------------------

   P :=
     Make_Package
       (Device          => STM32F746,
        Version         => 2,
        Size            => 4_096,
        Target          => Slot_B,
        Expected_Digest => D2,
        Signature_Tag   => Valid_Signature,
        Good_Magic      => True);


   Verify_And_Stage
     ("Valid signed firmware V2",
      P,
      Manifest_Length,
      2002,
      True,
      No_Reject,
      Accepted);


   if Accepted then

      Finish_Install (S);

      Start_Trial (S);

      Check
        (S.Active = Slot_B
         and then S.B.Status = Trial,
         "V2 entered trial boot");

      Report_Trial_Result
        (S,
         Success => True);

   end if;


   Check
     (S.Active = Slot_B
      and then S.B.Status = Confirmed
      and then S.Highest_Confirmed = 2,
      "V2 became confirmed firmware");


   Print_State
     ("AFTER VALID V2 UPDATE");


   --------------------------------------------------
   -- TEST 2: REPLAY / ROLLBACK ATTACK
   --------------------------------------------------

   P :=
     Make_Package
       (STM32F746,
        1,
        4_096,
        Inactive_Slot (S),
        D1,
        Valid_Signature,
        True);


   Verify_And_Stage
     ("Replay attack using old V1",
      P,
      Manifest_Length,
      1001,
      False,
      Rollback_Attempt,
      Accepted);


   --------------------------------------------------
   -- TEST 3: WRONG DEVICE
   --------------------------------------------------

   P :=
     Make_Package
       (Unknown_Device,
        3,
        4_096,
        Inactive_Slot (S),
        D3,
        Valid_Signature,
        True);


   Verify_And_Stage
     ("Wrong-device firmware",
      P,
      Manifest_Length,
      3003,
      False,
      Wrong_Device,
      Accepted);


   --------------------------------------------------
   -- TEST 4: BAD / UNSIGNED PACKAGE
   --------------------------------------------------

   P :=
     Make_Package
       (STM32F746,
        3,
        4_096,
        Inactive_Slot (S),
        D3,
        Byte (0),
        True);


   Verify_And_Stage
     ("Invalid signature",
      P,
      Manifest_Length,
      3003,
      False,
      Bad_Signature,
      Accepted);


   --------------------------------------------------
   -- TEST 5: MODIFIED FIRMWARE
   --------------------------------------------------

   P :=
     Make_Package
       (STM32F746,
        3,
        4_096,
        Inactive_Slot (S),
        D3,
        Valid_Signature,
        True);


   Verify_And_Stage
     ("Modified firmware digest mismatch",
      P,
      Manifest_Length,

      -- Wrong payload creates a different digest.
      9999,

      False,
      Digest_Mismatch,
      Accepted);


   --------------------------------------------------
   -- TEST 6: MALFORMED PACKAGE
   --------------------------------------------------

   P :=
     Make_Package
       (STM32F746,
        3,
        4_096,
        Inactive_Slot (S),
        D3,
        Valid_Signature,
        False);


   Verify_And_Stage
     ("Malformed manifest",
      P,
      Manifest_Length,
      3003,
      False,
      Malformed_Package,
      Accepted);


   --------------------------------------------------
   -- TEST 7: TRUNCATED PACKAGE
   --------------------------------------------------

   P :=
     Make_Package
       (STM32F746,
        3,
        4_096,
        Inactive_Slot (S),
        D3,
        Valid_Signature,
        True);


   Verify_And_Stage
     ("Truncated package",
      P,
      10,
      3003,
      False,
      Truncated_Package,
      Accepted);


   --------------------------------------------------
   -- TEST 8: OVERSIZED FIRMWARE
   --------------------------------------------------

   P :=
     Make_Package
       (STM32F746,
        3,
        65_000,
        Inactive_Slot (S),
        D3,
        Valid_Signature,
        True);


   Verify_And_Stage
     ("Oversized firmware image",
      P,
      Manifest_Length,
      3003,
      False,
      Invalid_Size,
      Accepted);


   --------------------------------------------------
   -- TEST 9: WRONG DESTINATION
   --------------------------------------------------

   P :=
     Make_Package
       (STM32F746,
        3,
        4_096,

        -- Active slot is intentionally wrong.
        S.Active,

        D3,
        Valid_Signature,
        True);


   Verify_And_Stage
     ("Wrong destination slot",
      P,
      Manifest_Length,
      3003,
      False,
      Wrong_Destination,
      Accepted);


   --------------------------------------------------
   -- TEST 10: VALID V3 BUT TRIAL FAILS
   --------------------------------------------------

   P :=
     Make_Package
       (STM32F746,
        3,
        4_096,
        Inactive_Slot (S),
        D3,
        Valid_Signature,
        True);


   Verify_And_Stage
     ("Valid V3 before failed trial",
      P,
      Manifest_Length,
      3003,
      True,
      No_Reject,
      Accepted);


   if Accepted then

      Finish_Install (S);

      Start_Trial (S);

      Report_Trial_Result
        (S,
         Success => False);

   end if;


   Check
     (S.Active = Slot_B
      and then S.B.Status = Confirmed
      and then S.B.Version = 2,
      "Failed V3 automatically rolled back to V2");


   Print_State
     ("AFTER FAILED V3 TRIAL");


   --------------------------------------------------
   -- TEST 11:
   -- POWER LOSS DURING SLOT WRITE
   --------------------------------------------------

   P :=
     Make_Package
       (STM32F746,
        4,
        4_096,
        Inactive_Slot (S),
        D4,
        Valid_Signature,
        True);


   Verify_And_Stage
     ("V4 staged before simulated power loss",
      P,
      Manifest_Length,
      4004,
      True,
      No_Reject,
      Accepted);


   --------------------------------------------------
   -- At this point slot is WRITING.
   -- Simulate reset before Finish_Install.
   --------------------------------------------------

   Recover_After_Reset (S);


   Check
     (S.Active = Slot_B
      and then S.B.Status = Confirmed
      and then S.A.Status = Invalid,
      "Power loss during write preserved V2");


   --------------------------------------------------
   -- TEST 12:
   -- RESET DURING TRIAL BOOT
   --------------------------------------------------

   P :=
     Make_Package
       (STM32F746,
        4,
        4_096,
        Inactive_Slot (S),
        D4,
        Valid_Signature,
        True);


   Verify_And_Stage
     ("V4 before reset during trial",
      P,
      Manifest_Length,
      4004,
      True,
      No_Reject,
      Accepted);


   if Accepted then

      Finish_Install (S);

      Start_Trial (S);

      --------------------------------------------------
      -- Simulated reset while V4 is TRIAL.
      --------------------------------------------------

      Recover_After_Reset (S);

   end if;


   Check
     (S.Active = Slot_B
      and then S.B.Status = Confirmed
      and then S.A.Status = Invalid,
      "Reset during trial rolled back to V2");


   --------------------------------------------------
   -- TEST 13:
   -- BOTH SLOTS UNUSABLE
   --------------------------------------------------

   S.A.Status :=
     Invalid;

   S.B.Status :=
     Invalid;


   Recover_After_Reset (S);


   Check
     (S.Recovery_Mode,
      "Both unusable slots force recovery-only mode");


   Print_State
     ("FINAL RECOVERY STATE");


   --------------------------------------------------
   -- RESULTS
   --------------------------------------------------

   New_Line;

   Put_Line
     ("========================================");

   Put_Line
     ("FINAL TEST RESULTS");

   Put_Line
     ("PASS: "
      & Natural'Image
          (Pass_Count));

   Put_Line
     ("FAIL: "
      & Natural'Image
          (Fail_Count));

   Put_Line
     ("========================================");


   if Fail_Count = 0 then

      Put_Line
        ("RESULT: ALL SECURE-BOOT TESTS PASSED");

      Ada.Command_Line.Set_Exit_Status
        (Ada.Command_Line.Success);

   else

      Put_Line
        ("RESULT: TEST FAILURES DETECTED");

      Ada.Command_Line.Set_Exit_Status
        (Ada.Command_Line.Failure);

   end if;

end Secure_Boot_Demo;