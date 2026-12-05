package body Secure_Boot
  with SPARK_Mode => On
is

   --------------------------------------------------
   -- MANIFEST FORMAT
   --
   -- Bytes 1-4   : Magic "SBUP"
   -- Byte 5      : Device
   -- Bytes 6-7   : Version
   -- Bytes 8-9   : Firmware size
   -- Byte 10     : Target slot
   -- Bytes 11-42 : Digest
   -- Byte 43     : Signature tag
   -- Bytes 44-45 : Reserved
   --------------------------------------------------

   function Parse_Manifest
     (Data   : Package_Bytes;
      Length : Received_Length)
      return Manifest
   is

      M : Manifest;

      Version_Value : Natural;

      Size_Value : Natural;

   begin

      --------------------------------------------------
      -- TRUNCATED PACKAGE
      --------------------------------------------------

      if Length < Manifest_Length then

         M.Parse :=
           Truncated;

         return M;

      end if;


      --------------------------------------------------
      -- MAGIC BYTES = "SBUP"
      --------------------------------------------------

      if Natural (Data (1)) /= 16#53#
        or else Natural (Data (2)) /= 16#42#
        or else Natural (Data (3)) /= 16#55#
        or else Natural (Data (4)) /= 16#50#
      then

         M.Parse :=
           Malformed;

         return M;

      end if;


      --------------------------------------------------
      -- DEVICE ID
      --------------------------------------------------

      if Natural (Data (5)) = 1 then

         M.Device :=
           STM32F746;

      else

         M.Device :=
           Unknown_Device;

      end if;


      --------------------------------------------------
      -- VERSION
      --------------------------------------------------

      Version_Value :=
        Natural (Data (6)) * 256
        + Natural (Data (7));

      M.Version :=
        Firmware_Version
          (Version_Value);


      --------------------------------------------------
      -- FIRMWARE SIZE
      --------------------------------------------------

      Size_Value :=
        Natural (Data (8)) * 256
        + Natural (Data (9));

      M.Size :=
        Image_Size
          (Size_Value);


      --------------------------------------------------
      -- TARGET SLOT
      --------------------------------------------------

      case Natural (Data (10)) is

         when 0 =>

            M.Target :=
              Slot_A;

         when 1 =>

            M.Target :=
              Slot_B;

         when others =>

            M.Parse :=
              Malformed;

            return M;

      end case;


      --------------------------------------------------
      -- DIGEST
      --------------------------------------------------

      for I in M.Expected_Digest'Range loop

         M.Expected_Digest (I) :=
           Data (10 + I);

      end loop;


      --------------------------------------------------
      -- SIGNATURE TAG
      --------------------------------------------------

      M.Signature_Tag :=
        Data (43);


      --------------------------------------------------
      -- RESERVED BYTES MUST BE ZERO
      --------------------------------------------------

      if Natural (Data (44)) /= 0
        or else Natural (Data (45)) /= 0
      then

         M.Parse :=
           Malformed;

         return M;

      end if;


      M.Parse :=
        Parsed_OK;

      return M;

   end Parse_Manifest;


   --------------------------------------------------
   -- VERIFY UPDATE
   --------------------------------------------------

   procedure Verify_Update
     (M                 : Manifest;
      Signature_OK      : Boolean;
      Actual_Digest     : Digest_Type;
      Highest_Confirmed : Firmware_Version;
      Expected_Target   : Slot_Id;
      Result            : out Verification_Result)
   is
   begin

      if M.Parse = Malformed then

         Result :=
           (Accepted => False,
            Reason   => Malformed_Package);


      elsif M.Parse = Truncated then

         Result :=
           (Accepted => False,
            Reason   => Truncated_Package);


      elsif not Signature_OK then

         Result :=
           (Accepted => False,
            Reason   => Bad_Signature);


      elsif M.Device /= STM32F746 then

         Result :=
           (Accepted => False,
            Reason   => Wrong_Device);


      elsif M.Version <= Highest_Confirmed then

         Result :=
           (Accepted => False,
            Reason   => Rollback_Attempt);


      elsif M.Size = 0
        or else M.Size > Max_Image_Size
      then

         Result :=
           (Accepted => False,
            Reason   => Invalid_Size);


      elsif M.Target /= Expected_Target then

         Result :=
           (Accepted => False,
            Reason   => Wrong_Destination);


      elsif M.Expected_Digest /= Actual_Digest then

         Result :=
           (Accepted => False,
            Reason   => Digest_Mismatch);


      else

         Result :=
           (Accepted => True,
            Reason   => No_Reject);

      end if;

   end Verify_Update;


   --------------------------------------------------
   -- INITIALIZE
   --------------------------------------------------

   procedure Initialize
     (S               : out Boot_State;
      Initial_Version : Firmware_Version;
      Initial_Digest  : Digest_Type)
   is
   begin

      S :=
        (A =>
           (Version => Initial_Version,
            Status  => Confirmed,
            Digest  => Initial_Digest),

         B =>
           (Version => 0,
            Status  => Empty,
            Digest  => (others => 0)),

         Active =>
           Slot_A,

         Highest_Confirmed =>
           Initial_Version,

         Recovery_Mode =>
           False);

   end Initialize;


   --------------------------------------------------
   -- BEGIN INSTALL
   --------------------------------------------------

   procedure Begin_Install
     (S             : in out Boot_State;
      M             : Manifest;
      Actual_Digest : Digest_Type)
   is
   begin

      if S.Active = Slot_A then

         S.B :=
           (Version => M.Version,
            Status  => Writing,
            Digest  => Actual_Digest);

      else

         S.A :=
           (Version => M.Version,
            Status  => Writing,
            Digest  => Actual_Digest);

      end if;

      S.Recovery_Mode :=
        False;

   end Begin_Install;


   --------------------------------------------------
   -- FINISH INSTALL
   --------------------------------------------------

   procedure Finish_Install
     (S : in out Boot_State)
   is
   begin

      if S.Active = Slot_A then

         S.B.Status :=
           Verified;

      else

         S.A.Status :=
           Verified;

      end if;

   end Finish_Install;


   --------------------------------------------------
   -- START TRIAL
   --------------------------------------------------

   procedure Start_Trial
     (S : in out Boot_State)
   is
   begin

      if S.Active = Slot_A then

         S.B.Status :=
           Trial;

         S.Active :=
           Slot_B;

      else

         S.A.Status :=
           Trial;

         S.Active :=
           Slot_A;

      end if;

   end Start_Trial;


   --------------------------------------------------
   -- REPORT TRIAL RESULT
   --------------------------------------------------

   procedure Report_Trial_Result
     (S       : in out Boot_State;
      Success : Boolean)
   is
   begin

      if Success then

         --------------------------------------------------
         -- NEW FIRMWARE BECOMES CONFIRMED
         --------------------------------------------------

         if S.Active = Slot_A then

            S.A.Status :=
              Confirmed;

            S.Highest_Confirmed :=
              S.A.Version;

         else

            S.B.Status :=
              Confirmed;

            S.Highest_Confirmed :=
              S.B.Version;

         end if;

         S.Recovery_Mode :=
           False;


      else

         --------------------------------------------------
         -- FAILED TRIAL
         -- INVALIDATE NEW IMAGE AND ROLLBACK
         --------------------------------------------------

         if S.Active = Slot_A then

            S.A.Status :=
              Invalid;

            if S.B.Status = Confirmed then

               S.Active :=
                 Slot_B;

               S.Recovery_Mode :=
                 False;

            else

               S.Recovery_Mode :=
                 True;

            end if;


         else

            S.B.Status :=
              Invalid;

            if S.A.Status = Confirmed then

               S.Active :=
                 Slot_A;

               S.Recovery_Mode :=
                 False;

            else

               S.Recovery_Mode :=
                 True;

            end if;

         end if;

      end if;

   end Report_Trial_Result;


   --------------------------------------------------
   -- RECOVER AFTER RESET / POWER LOSS
   --------------------------------------------------

   procedure Recover_After_Reset
     (S : in out Boot_State)
   is
   begin

      --------------------------------------------------
      -- PARTIAL SLOT WRITES ARE NEVER BOOTABLE
      --------------------------------------------------

      if S.A.Status = Writing then

         S.A.Status :=
           Invalid;

      end if;

      if S.B.Status = Writing then

         S.B.Status :=
           Invalid;

      end if;


      --------------------------------------------------
      -- A RESET DURING TRIAL COUNTS AS FAILURE
      --------------------------------------------------

      if S.Active = Slot_A then

         if S.A.Status = Trial then

            S.A.Status :=
              Invalid;

         end if;

      else

         if S.B.Status = Trial then

            S.B.Status :=
              Invalid;

         end if;

      end if;


      --------------------------------------------------
      -- CHOOSE A CONFIRMED IMAGE
      --------------------------------------------------

      if S.Active = Slot_A then

         if S.A.Status = Confirmed then

            S.Recovery_Mode :=
              False;

         elsif S.B.Status = Confirmed then

            S.Active :=
              Slot_B;

            S.Recovery_Mode :=
              False;

         else

            S.Recovery_Mode :=
              True;

         end if;


      else

         if S.B.Status = Confirmed then

            S.Recovery_Mode :=
              False;

         elsif S.A.Status = Confirmed then

            S.Active :=
              Slot_A;

            S.Recovery_Mode :=
              False;

         else

            S.Recovery_Mode :=
              True;

         end if;

      end if;

   end Recover_After_Reset;

end Secure_Boot;