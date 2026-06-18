raw_logs = []
processed_logs = []


def clean_and_input_logs():
    """Nhập dữ liệu log thô từ người dùng, làm sạch các ký tự đặc biệt (!@#$),

    tách chuỗi thành danh sách bằng dấu ';' và lưu vào biến toàn cục raw_logs.
    """
    global raw_logs
    print("\n--- NẠP DỮ LIỆU LOG ---")
    user_input = input("Nhập chuỗi log thô (cách nhau bởi dấu ;): ")

    if not user_input.strip():
        print("Dữ liệu nhập vào trống.")
        return

    # Bẫy dữ liệu rác: Tạo bảng ánh xạ để xóa ! @ # $
    delete_table = str.maketrans("", "", "!@#$")
    cleaned_string = user_input.translate(delete_table)

    # Tách chuỗi thành list và loại bỏ khoảng trắng thừa ở hai đầu mỗi log
    raw_logs = [log.strip() for log in cleaned_string.split(";") if log.strip()]

    print(f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống.")


def filter_high_alerts():
    """Duyệt qua raw_logs bằng List Comprehension để lọc ra các log chứa từ khóa

    'ERROR' hoặc 'CRITICAL' (không phân biệt hoa thường).
    Lưu kết quả vào biến processed_logs.
    """
    global raw_logs, processed_logs

    # Bẫy 1: Kiểm tra dữ liệu rỗng
    if not raw_logs:
        print("\nChưa có dữ liệu log, vui lòng thực hiện chức năng 1.")
        return

    print("\n--- LỌC CẢNH BÁO ---")

    # Sử dụng List Comprehension theo yêu cầu bắt buộc
    processed_logs = [
        log
        for log in raw_logs
        if "error" in log.lower() or "critical" in log.lower()
    ]

    if not processed_logs:
        print("Không tìm thấy cảnh báo nguy hiểm (ERROR/CRITICAL) nào.")
    else:
        print(f"Tìm thấy {len(processed_logs)} cảnh báo nguy hiểm:")
        for log in processed_logs:
            print(f"- {log}")


def mask_ip_addresses():
    """Duyệt qua processed_logs, tìm các chuỗi có định dạng IP (chứa dấu chấm)

    và che giấu 2 dải số cuối thành '*.*'.

    Returns:
        list: Danh sách các log đã được mã hóa IP.
    """
    global processed_logs

    # Bẫy 1: Kiểm tra dữ liệu rỗng
    if not processed_logs:
        print("\nChưa có dữ liệu log, vui lòng thực hiện chức năng 1.")
        return []

    print("\n--- MÃ HÓA IP ---")
    masked_list = []

    for log in processed_logs:
        words = log.split()
        masked_words = []

        for word in words:
            # Bẫy 2: Kiểm tra định dạng IP đơn giản (chứa dấu chấm và có 4 phần tách biệt)
            # Giúp nhận diện chính xác IP, tránh nhầm với các từ kết thúc bằng dấu chấm câu.
            parts = word.split(".")
            if len(parts) == 4 and all(p.isdigit() for p in parts):
                # Thay thế 2 octet cuối bằng *
                masked_ip = f"{parts[0]}.{parts[1]}.*.*"
                masked_words.append(masked_ip)
            else:
                # Nếu không phải IP, giữ nguyên từ đó (Bẫy 2)
                masked_words.append(word)

        # Gộp các từ lại thành dòng log hoàn chỉnh
        masked_list.append(" ".join(masked_words))

    # In kết quả báo cáo
    print("Báo cáo log an toàn:")
    for idx, log in enumerate(masked_list, 1):
        print(f"{idx}. {log}")

    return masked_list


def exit_system():
    """Hiển thị thông báo kết thúc và thoát khỏi chương trình."""
    print("\nĐang đóng hệ thống... Tạm biệt!")
    sys.exit(0)


def main():
    """Hàm điều khiển chính, hiển thị Menu giao diện dòng lệnh."""
    while True:
        print("\n============= SECURITY LOG ANALYZER =============")
        print("1. Nhập và làm sạch dữ liệu Log thô")
        print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
        print("3. Mã hóa địa chỉ IP (Masking)")
        print("4. Đóng hệ thống")
        print("=================================================")

        choice = input("Chọn chức năng (1-4): ").strip()

        if choice == "1":
            clean_and_input_logs()
        elif choice == "2":
            filter_high_alerts()
        elif choice == "3":
            mask_ip_addresses()
        elif choice == "4":
            exit_system()
        else:
            print("Lựa chọn không hợp lệ! Vui lòng chọn từ 1 đến 4.")


if __name__ == "__main__":
    main()