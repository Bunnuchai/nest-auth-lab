// src/auth/auth.controller.ts
import { Body, Controller, Get, Post, Req, UseGuards } from '@nestjs/common';
import { AuthService } from './auth.service';
import { AuthDto } from './dto/auth.dto';
import { AuthGuard } from '@nestjs/passport';

@Controller('auth')
export class AuthController {
    constructor(private authService: AuthService) { }

    @Post('signup') //ลงทะเบียนผู้ใช้ใหม่
    signup(@Body() dto: AuthDto) { //รับข้อมูลการลงทะเบียนจากร่างกายคำขอ
        return this.authService.signUp(dto); //เรียกใช้บริการการตรวจสอบสิทธิ์เพื่อลงทะเบียนผู้ใช้ใหม่
    }

    @Post('signin') //ลงชื่อเข้าใช้ผู้ใช้ที่มีอยู่
    signin(@Body() dto: AuthDto) { //รับข้อมูลการลงชื่อเข้าใช้จากร่างกายคำขอ
        return this.authService.signIn(dto);//เรียกใช้บริการการตรวจสอบสิทธิ์เพื่อดำเนินการลงชื่อเข้าใช้
    }

    @UseGuards(AuthGuard('jwt'))//ป้องกันเส้นทางนี้ด้วยกลยุทธ์ JWT ต้องมีการตรวจสอบสิทธิ์ก่อนเข้าถึง
    @Get('profile')//ดึงข้อมูลโปรไฟล์ของผู้ใช้ที่ได้รับการตรวจสอบสิทธิ์
    getProfile(@Req() req: any) {//รับคำขอที่มีข้อมูลผู้ใช้ที่ได้รับการตรวจสอบสิทธิ์
        return req.user;//ส่งกลับข้อมูลโปรไฟล์ของผู้ใช้
    }
}
